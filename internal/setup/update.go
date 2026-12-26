package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/Mergemat/continuity/internal/buildinfo"
)

var (
	savedMismatch  = failure{"profile_changed", "check the selected Continuity profile and its saved address"}
	notManaged     = failure{"unmanaged_gateway", "could not match the running service to this pairing. Check the SSH destination and saved profile"}
	active         = failure{"gateway_active", "switch away from this VPN and finish any pending change before updating"}
	interrupted    = failure{"update_interrupted", "could not confirm the gateway state. Check SSH and retry the update"}
	rolledBack     = failure{"rolled_back", "verification failed. The previous gateway was restored"}
	rollbackFailed = failure{"rollback_failed", "could not restart the previous gateway. Check the service on the VPS"}
	versionPattern = regexp.MustCompile(`^(dev|[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})$`)
	devicePattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
)

type updateEvent struct {
	Phase     string
	From, To  string `json:",omitempty"`
	CoverDest string `json:",omitempty"`
	Gateway   string `json:",omitempty"`
	Current   bool   `json:",omitempty"`
}

type savedProfile struct {
	Name, Source string
	FullTunnel   bool
	Node         struct {
		Username, Address, Protocol string
		Port                        int
		Packet                      struct {
			Flow, UDP, Extended              bool
			Alternate, CoverSNI, Prefer, DNS string
			CoverPort, ServicePort           int
		}
	}
}

func (c celare) loadProfile(ctx context.Context, name string) (savedProfile, error) {
	var profile savedProfile
	var list []struct{ Name, Protocol, Source string }
	if err := c.run(ctx, &list, "nodes", "list"); err != nil {
		return profile, err
	}
	for _, entry := range list {
		if entry.Name != name {
			continue
		}
		if entry.Source != "config" || entry.Protocol != "continuity" {
			return profile, profileTaken
		}
		if err := c.run(ctx, &profile, "nodes", "show", "--reveal", "--", name); err != nil {
			return profile, err
		}
		n := profile.Node
		if profile.Source != "config" || profile.Name != name || n.Protocol != "continuity" || !devicePattern.MatchString(n.Username) || n.Port < 1024 || n.Port > 65535 || !n.Packet.UDP {
			return profile, profileTaken
		}
		if _, err := gatewayIP(n.Address); err != nil {
			return profile, profileTaken
		}
		return profile, nil
	}
	return profile, nil
}

func (c celare) available(ctx context.Context, profile savedProfile) error {
	got, err := c.loadProfile(ctx, profile.Name)
	if err != nil || got != profile {
		return savedMismatch
	}
	var status struct {
		State, Node string
		Pending     *json.RawMessage
		Recovering  bool
	}
	if err := c.run(ctx, &status, "status"); err != nil {
		return failure{"service_outdated", "check the Celare background service before updating"}
	}
	if status.Pending != nil || status.Recovering || status.State != "down" && (status.State != "up" || status.Node == profile.Name) {
		return active
	}
	return nil
}

// Read the saved endpoint, identity and permissions. A user-supplied SSH
// alias is only a route to the host, never authority to replace a pairing.
func (o options) update(ctx context.Context, c celare, gateways string, step func(int, string)) error {
	profile, err := c.loadProfile(ctx, o.name)
	if err != nil {
		return err
	}
	n := profile.Node
	if profile.Name == "" || o.editor == nil && o.address != "" && o.address != n.Address {
		return savedMismatch
	}
	original := o
	o.device, o.address, o.port, o.allPorts = n.Username, n.Address, n.Port, n.Packet.Extended
	o.servicePort = n.Packet.ServicePort
	o.alternate = ""
	if n.Packet.Alternate != "" {
		alt, err := netip.ParseAddrPort(n.Packet.Alternate)
		if err != nil || int(alt.Port()) != n.Port || checkAlternate(n.Address, alt.Addr().String()) != nil {
			return savedMismatch
		}
		o.alternate = alt.Addr().String()
	}
	dir := filepath.Join(c.dir, "continuity", o.device)
	req, err := o.deviceRequest(dir, true)
	if err != nil {
		return err
	}
	req.Upgrade, req.Check, req.DeviceID, req.ServicePort = true, o.check, n.Username, n.Packet.ServicePort
	o.fullTunnel, o.dns = profile.FullTunnel, n.Packet.DNS
	if o.editor != nil {
		o, req.Edit, err = original.edited(profile, o)
		if err != nil {
			return err
		}
	}
	if !o.check {
		if err = c.available(ctx, profile); err != nil {
			return err
		}
		if !o.fullTunnel {
			args := []string{"config", "check", "--flow"}
			if o.dns != "" {
				args = append(args, "--flow-dns", o.dns)
			}
			if err = c.run(ctx, nil, args...); err != nil {
				return err
			}
		}
	}
	prepare := func() error {
		return c.available(ctx, profile)
	}
	var undo func() error
	var trial updateEvent
	if o.editor != nil {
		o.trial = &trial
		if req.Edit == nil {
			step(2, "Checking the saved pairing")
			step(3, "Preparing the new profile")
			step(4, "Testing HTTPS through Flow")
			_, err := o.editor.VerifySave(ctx, o.name, o.link(o.address), o.fullTunnel, prepare)
			return err
		}
	}
	step(2, "Checking gateway version and pairing")
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd, data, err := o.ssh(ctx, gateways, req)
	if err != nil {
		return err
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	verify := func() error {
		if err := c.available(ctx, profile); err != nil {
			return err
		}
		if o.editor != nil {
			if req.Edit.CoverDest == nil && trial.CoverDest != "" && trial.CoverDest != "none" {
				if validateCover(trial.CoverDest) != nil {
					return notManaged
				}
				o.cover = trial.CoverDest
				o.unknownCoverPort = false
			}
			pinPath := filepath.Join(dir, "gateway.pem")
			next := []byte(trial.Gateway)
			if len(next) > 0 {
				if err := checkReissue(req.Pin, next, o.address, o.alternate); err != nil {
					return err
				}
				if err := replacePin(pinPath, req.Pin, next); err != nil {
					return err
				}
				undo = func() error { return replacePin(pinPath, next, req.Pin) }
			}
			rollback, e := o.editor.VerifySave(ctx, o.name, o.link(o.address), o.fullTunnel, prepare)
			if e != nil {
				return e
			}
			restore := undo
			undo = func() error {
				err := rollback()
				if restore != nil {
					err = errors.Join(err, restore())
				}
				return err
			}
			return nil
		}
		if n.Packet.Flow {
			return c.test(ctx, o.name)
		}
		// Celare verifies the candidate over HTTPS before atomically editing
		// only the link, using the configuration it just tested.
		var result struct {
			Name, Transport string
			Verified        bool
		}
		err := c.run(ctx, &result, "nodes", "transport", "--", o.name, "flow")
		if err != nil || !result.Verified || result.Name != o.name || result.Transport != "flow" {
			return probeFailed
		}
		return nil
	}
	_, err = in.Write(data)
	if err == nil {
		err = o.exchange(out, in, prepare, verify, step)
	}
	in.Close()
	out.Close()
	wait := cmd.Wait()
	if err != nil && undo != nil {
		if e := undo(); e != nil {
			return failure{"local_rollback_failed", "could not restore the local Flow profile. Check the pairing before reconnecting"}
		}
	}
	if wait != nil && cmd.ProcessState.ExitCode() == 255 && (err == nil || errors.Is(err, io.EOF) || errors.Is(err, syscall.EPIPE)) {
		return failure{"ssh_failed", "verify your SSH login and host key in Terminal"}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.EPIPE) {
		return interrupted
	}
	if err != nil {
		return err
	}
	if wait != nil {
		return interrupted
	}
	return nil
}

func (o options) exchange(out io.Reader, in io.Writer, prepare, verify func() error, step func(int, string)) error {
	dec := json.NewDecoder(io.LimitReader(out, 32768))
	var plan updateEvent
	if err := dec.Decode(&plan); err != nil {
		return err
	}
	if plan.Phase == "occupied" {
		return ErrPortTaken
	}
	if plan.Phase == "newer" {
		return failure{"newer_gateway", "the VPS has a newer gateway. Update Celare first"}
	}
	if plan.Phase != "inspect" || !versionPattern.MatchString(plan.From) || plan.To != buildinfo.Version {
		return notManaged
	}
	if o.app && o.editor == nil {
		fmt.Printf("[version:%s:%s]\n", plan.From, plan.To)
	} else if !o.app {
		fmt.Printf("Installed gateway %s · bundled Flow %s\n", plan.From, plan.To)
	}
	if o.check {
		return nil
	}
	if err := prepare(); err != nil {
		return err
	}
	step(3, "Preparing the gateway")
	if _, err := io.WriteString(in, "Y"); err != nil {
		return interrupted
	}
	var state updateEvent
	if dec.Decode(&state) != nil {
		return interrupted
	}
	if state.Phase == "test" {
		if o.trial != nil {
			*o.trial = state
		}
		step(4, "Testing HTTPS through Flow")
		err := verify()
		vote := "Y"
		if err != nil {
			vote = "N"
		}
		if _, e := io.WriteString(in, vote); e != nil {
			return interrupted
		}
		if dec.Decode(&state) != nil {
			return interrupted
		}
		if state.Phase == "done" && err == nil {
			return nil
		}
		if plan.Current && err != nil {
			return err
		}
	}
	switch state.Phase {
	case "restored":
		return rolledBack
	case "rollback_failed":
		return rollbackFailed
	case "unmanaged":
		return notManaged
	}
	return interrupted
}
