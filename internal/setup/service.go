package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Mergemat/continuity/internal/buildinfo"
	"github.com/Mergemat/continuity/internal/identity"
	"github.com/Mergemat/continuity/internal/relay"
)

// The client supplies no service names, executable paths or shell fragments.
// Only these installer layouts can participate in an in-place update.
type installation struct {
	unit, binary, config string
}

func layouts(base, units string, port int) []installation {
	name := "continuity-flow-" + strconv.Itoa(port)
	return []installation{
		{filepath.Join(units, name+".service"), filepath.Join(base, name, "continuity"), filepath.Join(base, name, "server.json")},
		{filepath.Join(units, "continuity-flow2.service"), filepath.Join(base, "continuity-flow", "continuity2"), filepath.Join(base, "continuity-flow", "gateway.json")},
		{filepath.Join(units, "continuity-gateway.service"), filepath.Join(base, "continuity-gateway", "continuity"), filepath.Join(base, "continuity-gateway", "state", "server.json")},
	}
}

func trusted(path string, dir bool) bool {
	st, err := os.Lstat(path)
	return err == nil && safeRootFile(st) && st.IsDir() == dir && (dir || st.Mode().IsRegular())
}

// Compare the running inode with the protected executable. An inactive
// service, uncommitted unit changes or drop-ins require operator review.
func (i installation) running() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID,FragmentPath,DropInPaths,NeedDaemonReload,ActiveState", filepath.Base(i.unit)).Output()
	if err != nil {
		return false
	}
	fields := map[string]string{}
	for line := range strings.Lines(string(out)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		fields[k] = v
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	if err != nil || pid <= 1 || fields["FragmentPath"] != i.unit || fields["DropInPaths"] != "" || fields["NeedDaemonReload"] != "no" || fields["ActiveState"] != "active" {
		return false
	}
	running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	binary, e := os.Stat(i.binary)
	return err == nil && e == nil && os.SameFile(running, binary)
}

func (i installation) restart() error {
	// Rollback must still work after the SSH command's context was cancelled.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "systemctl", "restart", filepath.Base(i.unit)).Run(); err != nil {
		return err
	}
	raw, err := os.ReadFile(i.config)
	var cfg struct{ Listen string }
	if err != nil || json.Unmarshal(raw, &cfg) != nil {
		return notManaged
	}
	for range 20 {
		if i.running() {
			// Type=exec can be active before the service has bound its sockets.
			if conn, err := net.DialTimeout("tcp", cfg.Listen, 250*time.Millisecond); err == nil {
				conn.Close()
				return nil
			}
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return gatewayFailed
}

func (i installation) matches(r request) bool {
	dir := filepath.Dir(i.config)
	if !trusted(filepath.Dir(i.binary), true) || !trusted(dir, true) || !trusted(i.unit, false) || !trusted(i.binary, false) || !trusted(i.config, false) {
		return false
	}
	unit, err := os.ReadFile(i.unit)
	if err != nil {
		return false
	}
	lines := strings.Split(string(unit), "\n")
	if !slices.Contains(lines, "ExecStart="+i.binary+" serve "+filepath.Base(i.config)) || !slices.Contains(lines, "DynamicUser=yes") {
		return false
	}
	for _, name := range []string{"gateway.key", "gateway.pem", "device.pem", filepath.Base(i.config)} {
		path := filepath.Join(dir, name)
		if !trusted(path, false) || !slices.Contains(lines, "LoadCredential="+name+":"+path) {
			return false
		}
	}
	for name, want := range map[string][]byte{"gateway.pem": r.Pin, "device.pem": r.Device} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			return false
		}
	}
	_, _, err = identity.Load(filepath.Join(dir, "gateway"), []string{filepath.Join(dir, "device.pem")}, true)
	return err == nil
}

// A Flow update keeps the original configuration byte for byte. Only the
// original single-device installer needs a one-time policy translation.
func (i installation) replacement(r request, raw []byte) ([]byte, error) {
	var cfg struct {
		Listen, Identity     string
		Alternate            string `json:"alternate_listen"`
		CoverDest            string `json:"cover_dest"`
		Downloads, Datagrams bool
		Devices              []struct {
			relay.Device
			Web  bool
			Auto bool `json:"auto_limit"`
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || cfg.Identity != "gateway" || len(cfg.Devices) != 1 {
		return nil, notManaged
	}
	endpoint, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || int(endpoint.Port()) != r.Port || !endpoint.Addr().IsUnspecified() && endpoint.Addr().String() != r.Address {
		return nil, notManaged
	}
	d := cfg.Devices[0]
	ports := ""
	if r.AllPorts {
		ports = "1-52,54-65535"
	}
	if !d.UDP || d.Certificate != "device.pem" || d.UDPPorts != ports || d.TCPPorts != ports {
		return nil, notManaged
	}
	if !d.Web && !d.Auto && cfg.Alternate == "" {
		if !cfg.Datagrams && !cfg.Downloads || r.Alternate != "" && !endpoint.Addr().IsUnspecified() {
			return nil, notManaged
		}
		if r.Edit != nil {
			e := r.Edit
			if !e.valid() {
				return nil, notManaged
			}
			if e.Port != r.Port || e.Address != r.Address || e.Alternate != r.Alternate {
				if endpoint.Addr().IsUnspecified() {
					cfg.Listen = listenFor(e.Address, e.Alternate, e.Port)
				} else if e.Alternate == "" {
					cfg.Listen = netip.AddrPortFrom(netip.MustParseAddr(e.Address), uint16(e.Port)).String()
				} else {
					return nil, notManaged
				}
			}
			if e.CoverDest != nil {
				cfg.CoverDest = *e.CoverDest
			}
			d.TCPPorts, d.UDPPorts = "", ""
			if e.AllPorts {
				d.TCPPorts = "1-52,54-65535"
				d.UDPPorts = d.TCPPorts
			}
			return json.Marshal(relay.ServerConfig{Listen: cfg.Listen, Identity: cfg.Identity, CoverDest: cfg.CoverDest, Downloads: cfg.Downloads, Datagrams: cfg.Datagrams, Devices: []relay.Device{d.Device}})
		}
		return nil, nil
	}
	if r.Edit != nil || cfg.CoverDest != "" {
		return nil, notManaged
	}
	if filepath.Base(i.unit) != "continuity-gateway.service" || !d.Auto || !d.Web || d.Limit != 0 || cfg.Downloads || cfg.Datagrams {
		return nil, notManaged
	}
	manifest := filepath.Join(filepath.Dir(i.config), "managed.json")
	var old struct {
		Device, Address, Alternate string
		Hashes                     map[string]string
		AllPorts                   bool `json:"all_ports"`
	}
	if !trusted(manifest, false) {
		return nil, notManaged
	}
	data, err := os.ReadFile(manifest)
	if err != nil || json.Unmarshal(data, &old) != nil || old.Device != r.DeviceID || old.Address != r.Address || old.AllPorts != r.AllPorts || old.Alternate != r.Alternate {
		return nil, notManaged
	}
	for _, path := range []string{i.binary, filepath.Join(filepath.Dir(i.config), "gateway.key"), filepath.Join(filepath.Dir(i.config), "gateway.pem")} {
		hash, err := fileDigest(path)
		if err != nil || fmt.Sprintf("%x", hash) != old.Hashes[filepath.Base(path)] {
			return nil, notManaged
		}
	}
	if r.Alternate != "" {
		alt, err := netip.ParseAddrPort(cfg.Alternate)
		if err != nil || alt.Addr().String() != r.Alternate || int(alt.Port()) != r.Port {
			return nil, notManaged
		}
		cfg.Listen = fmt.Sprintf("[::]:%d", r.Port)
	} else if cfg.Alternate != "" {
		return nil, notManaged
	}
	return json.Marshal(relay.ServerConfig{Listen: cfg.Listen, Identity: cfg.Identity, Datagrams: true, Devices: []relay.Device{d.Device}})
}

func compareVersions(from, to string) (int, error) {
	parse := func(s string) []int {
		var v []int
		for part := range strings.SplitSeq(s, ".") {
			x, _ := strconv.Atoi(part)
			v = append(v, x)
		}
		return v
	}
	if !versionPattern.MatchString(from) || !versionPattern.MatchString(to) || to == "dev" {
		return 0, notManaged
	}
	if from == "dev" {
		return -1, nil
	}
	return slices.Compare(parse(from), parse(to)), nil
}

func (i installation) inspect(ctx context.Context, src string, r request) (updateEvent, []byte, error) {
	var plan updateEvent
	if !i.matches(r) || !i.running() {
		return plan, nil, notManaged
	}
	raw, err := os.ReadFile(i.config)
	if err != nil {
		return plan, nil, err
	}
	replacement, err := i.replacement(r, raw)
	if err != nil {
		return plan, nil, err
	}
	// Only ask the already-running, root-owned program for its release.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, i.binary, "--version").Output()
	parts := strings.Fields(string(output))
	if err != nil || len(parts) < 2 || parts[0] != "continuity" {
		return plan, nil, notManaged
	}
	cmp, err := compareVersions(parts[1], buildinfo.Version)
	if err != nil {
		return plan, nil, err
	}
	if cmp > 0 {
		return updateEvent{Phase: "newer"}, nil, nil
	}
	if r.Edit != nil {
		if minVersion, err := compareVersions(parts[1], "0.4.0"); err != nil || minVersion < 0 {
			return plan, nil, notManaged
		}
		var target relay.ServerConfig
		if json.Unmarshal(replacement, &target) != nil {
			return plan, nil, notManaged
		}
		if r.Edit.Port != r.Port && available(target.Listen) != nil {
			return updateEvent{Phase: "occupied"}, nil, nil
		}
		return updateEvent{Phase: "inspect", From: parts[1], To: buildinfo.Version, CoverDest: target.CoverDest}, replacement, nil
	}
	hash, err := fileDigest(src)
	if err != nil {
		return plan, nil, err
	}
	current := matchesCore(i.binary, hash)
	if cmp == 0 && !current || current && replacement != nil {
		return plan, nil, notManaged
	}
	return updateEvent{Phase: "inspect", From: parts[1], To: buildinfo.Version, Current: current}, replacement, nil
}

// Hold the directory lock until the Mac has tested the new service and
// acknowledged it. EOF, cancellation, timeout and a failed test all abort.
func (r request) serveUpdate(ctx context.Context, input io.Reader, output io.Writer) error {
	enc := json.NewEncoder(output)
	fail := func() error { return enc.Encode(updateEvent{Phase: "unmanaged"}) }
	if r.Port < 1024 || r.Port > 65535 || !devicePattern.MatchString(r.DeviceID) || !trusted("/opt", true) || !trusted("/etc/systemd/system", true) {
		return fail()
	}
	if _, err := gatewayIP(r.Address); err != nil || checkAlternate(r.Address, r.Alternate) != nil {
		return fail()
	}
	if _, err := certificate(r.Pin, r.Address, r.Alternate); err != nil {
		return fail()
	}
	lock, err := lockDir("/opt")
	if err != nil {
		return fail()
	}
	defer lock.Close()
	src, err := os.Executable()
	if err != nil {
		return fail()
	}
	servicePort := r.ServicePort
	if servicePort == 0 {
		servicePort = r.Port
	}
	if servicePort < 1024 || servicePort > 65535 {
		return fail()
	}
	for _, i := range layouts("/opt", "/etc/systemd/system", servicePort) {
		plan, config, err := i.inspect(ctx, src, r)
		if err != nil {
			continue
		}
		if err = enc.Encode(plan); err != nil || r.Check || plan.Phase != "inspect" {
			return err
		}
		if !approve(ctx, input, 3*time.Minute) {
			return nil
		}
		next, updated, err := i.inspect(ctx, src, r)
		if err != nil || next != plan || !bytes.Equal(config, updated) {
			return fail()
		}
		pin, err := i.editPin(r)
		if err != nil {
			return fail()
		}
		test := func() bool {
			return enc.Encode(updateEvent{Phase: "test", Gateway: string(pin), CoverDest: plan.CoverDest}) == nil && approve(ctx, input, 75*time.Second)
		}
		state := "done"
		if plan.Current {
			if !test() {
				state = "unchanged"
			}
		} else if r.Edit != nil {
			state = i.apply("", config, pin, i.restart, test)
		} else {
			state = i.replace(src, config, i.restart, test)
		}
		return enc.Encode(updateEvent{Phase: state})
	}
	return fail()
}

func approve(ctx context.Context, input io.Reader, timeout time.Duration) bool {
	vote := make(chan bool, 1)
	go func() {
		var b [1]byte
		_, err := io.ReadFull(input, b[:])
		vote <- err == nil && b[0] == 'Y'
	}()
	select {
	case <-ctx.Done():
		return false
	case <-time.After(timeout):
		return false
	case ok := <-vote:
		return ok && ctx.Err() == nil
	}
}

// Stage on the destination filesystem. The old files remain linked until
// the client's positive verification, even if the service cannot start.
func (i installation) replace(src string, config []byte, restart func() error, test func() bool) string {
	return i.apply(src, config, nil, restart, test)
}

func (i installation) apply(src string, config, pin []byte, restart func() error, test func() bool) string {
	work, err := os.MkdirTemp(filepath.Dir(i.binary), ".update-")
	if err != nil {
		return "unmanaged"
	}
	retain := false
	defer func() {
		if !retain {
			os.RemoveAll(work)
		}
	}()
	type change struct{ path, backup, staged string }
	var changes []change
	for _, f := range []struct {
		name, path string
		data       []byte
	}{
		{"binary", i.binary, nil}, {"config", i.config, config}, {"gateway", filepath.Join(filepath.Dir(i.config), "gateway.pem"), pin},
	} {
		if f.data == nil && (f.name != "binary" || src == "") {
			continue
		}
		c := change{f.path, filepath.Join(work, f.name+".old"), filepath.Join(work, f.name+".new")}
		if os.Link(c.path, c.backup) != nil {
			return "unmanaged"
		}
		if f.data != nil {
			err = os.WriteFile(c.staged, f.data, 0600)
		} else {
			err = copyExecutable(src, c.staged)
		}
		if err != nil {
			return "unmanaged"
		}
		changes = append(changes, c)
	}
	applied := 0
	for _, c := range changes {
		if os.Rename(c.staged, c.path) != nil {
			break
		}
		applied++
	}
	if applied == len(changes) && restart() == nil && test() {
		return "done"
	}
	var restore error
	for _, c := range changes[:applied] {
		restore = errors.Join(restore, os.Rename(c.backup, c.path))
	}
	if restore != nil || restart() != nil {
		retain = true
		return "rollback_failed"
	}
	return "restored"
}
