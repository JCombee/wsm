package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/JCombee/wsm/internal/controlroom"
	"github.com/JCombee/wsm/internal/netpolicy"
)

// Client sends requests to wsm-helper.
type Client struct {
	Socket string
}

// Do sends one request and waits for the answer.
func (c *Client) Do(ctx context.Context, req Request) error {
	_, err := c.call(ctx, req)
	return err
}

// call sends one request and returns the response.
func (c *Client) call(ctx context.Context, req Request) (Response, error) {
	if err := req.Validate(); err != nil {
		return Response{}, fmt.Errorf("helper: %w", err)
	}
	data, err := json.Marshal(req)
	if err != nil {
		return Response{}, fmt.Errorf("helper: %w", err)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return Response{}, fmt.Errorf("helper: %w", err)
	}
	defer conn.Close()
	return exchangeResponse(ctx, conn.(*net.UnixConn), req, data)
}

// exchange sends one encoded request on uc and reads the response.
func exchange(ctx context.Context, uc *net.UnixConn, req Request, data []byte) error {
	_, err := exchangeResponse(ctx, uc, req, data)
	return err
}

// exchangeResponse is exchange that also returns the response.
func exchangeResponse(ctx context.Context, uc *net.UnixConn, req Request, data []byte) (Response, error) {
	if deadline, ok := ctx.Deadline(); ok {
		uc.SetDeadline(deadline)
	} else {
		uc.SetDeadline(time.Now().Add(5 * time.Minute))
	}
	stop := context.AfterFunc(ctx, func() { uc.SetDeadline(time.Now()) })
	defer stop()
	if _, err := uc.Write(data); err != nil {
		return Response{}, fmt.Errorf("helper %s: write: %w", req.Type, err)
	}
	if err := uc.CloseWrite(); err != nil {
		return Response{}, fmt.Errorf("helper %s: %w", req.Type, err)
	}
	raw, err := io.ReadAll(io.LimitReader(uc, MaxMessage+1))
	if err != nil {
		return Response{}, fmt.Errorf("helper %s: read: %w", req.Type, err)
	}
	if len(raw) > MaxMessage {
		return Response{}, fmt.Errorf("helper %s: response exceeds %d bytes", req.Type, MaxMessage)
	}
	if len(raw) == 0 {
		return Response{}, fmt.Errorf("helper %s: connection closed without a response", req.Type)
	}
	var resp Response
	if err := decodeStrict(raw, &resp); err != nil {
		return Response{}, fmt.Errorf("helper %s: decode response: %w", req.Type, err)
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "failed"
		}
		if resp.Code == CodeNotFound {
			return Response{}, fmt.Errorf("helper %s: %w: %s", req.Type, ErrNotFound, resp.Error)
		}
		return Response{}, fmt.Errorf("helper %s: %w", req.Type, errors.New(resp.Error))
	}
	return resp, nil
}

// CreateProjectUser asks the helper to create the user for uid.
func (c *Client) CreateProjectUser(ctx context.Context, uid int) error {
	return c.Do(ctx, Request{Type: TypeCreateProjectUser, UID: &uid})
}

// DeleteProjectUser asks the helper to remove the user for uid and its files.
func (c *Client) DeleteProjectUser(ctx context.Context, uid int) error {
	return c.Do(ctx, Request{Type: TypeDeleteProjectUser, UID: &uid})
}

// SetupWSM0 asks the helper to create the wsm0 interface.
func (c *Client) SetupWSM0(ctx context.Context) error {
	return c.Do(ctx, Request{Type: TypeSetupWSM0})
}

// ApplyBaseRules asks the helper to load the base nftables rules.
func (c *Client) ApplyBaseRules(ctx context.Context) error {
	return c.Do(ctx, Request{Type: TypeApplyBaseRules})
}

// serviceDeadline bounds a pull or ensure on the client side. It is longer
// than the helper's ten minutes, so the helper's own error arrives first.
const serviceDeadline = 11 * time.Minute

// PullServiceImage asks the helper to pull the image of a shared block for
// tag, unless it is present already.
func (c *Client) PullServiceImage(ctx context.Context, service, tag string) error {
	ctx, cancel := context.WithTimeout(ctx, serviceDeadline)
	defer cancel()
	return c.Do(ctx, Request{Type: TypePullServiceImage, Service: service, Tag: tag})
}

// EnsureServiceInstance asks the helper to write and start the instance of
// a shared block for tag on port, with password as its root password.
func (c *Client) EnsureServiceInstance(ctx context.Context, service, tag string, port int, password string) error {
	ctx, cancel := context.WithTimeout(ctx, serviceDeadline)
	defer cancel()
	return c.Do(ctx, Request{Type: TypeEnsureServiceInstance, Service: service, Tag: tag,
		Port: &port, Password: password})
}

// AllowService asks the helper to let project user uid reach port on wsm0.
func (c *Client) AllowService(ctx context.Context, uid, port int) error {
	return c.Do(ctx, Request{Type: TypeAllowService, UID: &uid, Port: &port})
}

// RevokeService asks the helper to take that grant away again.
func (c *Client) RevokeService(ctx context.Context, uid, port int) error {
	return c.Do(ctx, Request{Type: TypeRevokeService, UID: &uid, Port: &port})
}

// CreateControlRoomUser asks the helper to create the control-room user
// crUID for the project of projectUID, with its tenant socket directory.
func (c *Client) CreateControlRoomUser(ctx context.Context, crUID, projectUID int) error {
	return c.Do(ctx, Request{Type: TypeCreateControlRoomUser, UID: &projectUID, CRUID: &crUID})
}

// DeleteControlRoomUser asks the helper to remove the control-room user
// crUID and its files, including the tenant socket directory.
func (c *Client) DeleteControlRoomUser(ctx context.Context, crUID, projectUID int) error {
	return c.Do(ctx, Request{Type: TypeDeleteControlRoomUser, UID: &projectUID, CRUID: &crUID})
}

// EnsureControlRoomPod writes the Podman secrets and the Quadlet units of
// a control room's pod (ADR 0023, 0024).
func (c *Client) EnsureControlRoomPod(ctx context.Context, crUID, projectUID int, image, s3Image string, hosts controlroom.PodHosts, secrets controlroom.Secrets) error {
	return c.Do(ctx, Request{Type: TypeEnsureControlRoomPod, UID: &projectUID, CRUID: &crUID,
		Image: image, S3Image: s3Image, Hosts: &hosts, Secrets: &secrets})
}

// imageDeadline bounds a build or a move of control room images on the
// client side, a little longer than the helper's own limit.
const imageDeadline = 65 * time.Minute

// BuildControlRoomImages asks the helper to build the control room image
// as the build user and to pull the object store image, and returns their
// image IDs (ADR 0023).
func (c *Client) BuildControlRoomImages(ctx context.Context) (image, s3Image string, err error) {
	ctx, cancel := context.WithTimeout(ctx, imageDeadline)
	defer cancel()
	resp, err := c.call(ctx, Request{Type: TypeBuildControlRoomImages})
	if err != nil {
		return "", "", err
	}
	if !controlroom.ValidImageID(resp.Image) || !controlroom.ValidImageID(resp.S3Image) {
		return "", "", fmt.Errorf("helper %s: the response holds no image IDs", TypeBuildControlRoomImages)
	}
	return resp.Image, resp.S3Image, nil
}

// TransferControlRoomImages asks the helper to give control room crUID the
// approved images from the build user, unless it has them.
func (c *Client) TransferControlRoomImages(ctx context.Context, crUID int, image, s3Image string) error {
	ctx, cancel := context.WithTimeout(ctx, imageDeadline)
	defer cancel()
	return c.Do(ctx, Request{Type: TypeTransferControlRoomImages, CRUID: &crUID, Image: image, S3Image: s3Image})
}

// StartControlRoom starts a control room's pod.
func (c *Client) StartControlRoom(ctx context.Context, crUID int) error {
	return c.Do(ctx, Request{Type: TypeStartControlRoom, CRUID: &crUID})
}

// StopControlRoom stops a control room's pod.
func (c *Client) StopControlRoom(ctx context.Context, crUID int) error {
	return c.Do(ctx, Request{Type: TypeStopControlRoom, CRUID: &crUID})
}

// SetControlRoomEgress replaces a control room's egress allowlist and DNS
// switch (ADR 0025).
func (c *Client) SetControlRoomEgress(ctx context.Context, crUID int, rules []netpolicy.EgressRule, dns bool) error {
	egress := make([]string, 0, len(rules))
	for _, r := range rules {
		egress = append(egress, r.Spec())
	}
	return c.Do(ctx, Request{Type: TypeSetControlRoomEgress, CRUID: &crUID, Egress: &egress, DNS: &dns})
}

// ControlRoomStatus asks for the state of the fixed units of control room
// crUID's pod. It checks the answer again: the same units in the same
// order, each value valid.
func (c *Client) ControlRoomStatus(ctx context.Context, crUID int) ([]UnitStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.call(ctx, Request{Type: TypeControlRoomStatus, CRUID: &crUID})
	if err != nil {
		return nil, err
	}
	if err := checkUnitStatuses(resp.Units); err != nil {
		return nil, fmt.Errorf("helper %s: %w", TypeControlRoomStatus, err)
	}
	return resp.Units, nil
}
