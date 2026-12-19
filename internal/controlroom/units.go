package controlroom

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/JCombee/wsm/internal/cruid"
	"github.com/JCombee/wsm/internal/netpolicy"
)

// Names of what the units make. Every control room has its own Linux user
// and so its own Podman, so the names need no project or UID.
const (
	PodName            = "wsm-cr"
	PaperclipContainer = "wsm-cr-paperclip"
	PostgresContainer  = "wsm-cr-postgres"
	S3Container        = "wsm-cr-s3"
	InitContainer      = "wsm-cr-init"
	PaperclipVolume    = "wsm-cr-paperclip-data"
	PostgresVolume     = "wsm-cr-postgres-data"
	S3Volume           = "wsm-cr-s3-data"
	// PodService is the user service that runs the whole pod. Quadlet
	// names it after the .pod file, and it starts every container.
	PodService = "wsm-cr-pod.service"
)

// Ports and paths inside the pod.
const (
	// BoardContainerPort is where Paperclip listens in the pod.
	BoardContainerPort = 3100
	// TenantSocketMount is where the tenant socket appears in Paperclip's
	// container; the wsm plugin connects there.
	TenantSocketMount = "/run/wsm/tenant.sock"
	// The object store, on the pod's loopback only.
	s3Port   = 3900
	s3Region = "us-east-1"
	s3Bucket = "paperclip"
)

// A control room's board port on the host's loopback follows from its UID,
// so it needs no allocation and no column. The range keeps clear of the
// service ports (20000-20999) and the preview ports (47000-48999).
const (
	BoardPortMin = netpolicy.BoardPortMin
	BoardPortMax = netpolicy.BoardPortMax
)

// BoardPort returns the host port of the board of the control room with
// uid.
func BoardPort(uid int) (int, error) {
	if !cruid.Valid(uid) {
		return 0, fmt.Errorf("controlroom: uid %d is outside %d-%d", uid, cruid.Min, cruid.Max)
	}
	return BoardPortMin + uid - cruid.Min, nil
}

// limits caps one container's memory and processes. The values are spike
// 07's, which ran a whole control room on a 3.9 GB machine.
type limits struct {
	memory string
	pids   int
}

var (
	paperclipLimits = limits{"2g", 512}
	postgresLimits  = limits{"512m", 256}
	s3Limits        = limits{"256m", 128}
	initLimits      = limits{"256m", 64}
)

// PodConfig is what differs between control rooms.
type PodConfig struct {
	// UID is the control room's Linux UID; it sets the board port.
	UID int
	// TenantSocket is the host path of the control room's own tenant
	// socket: the only host path the pod gets (CLAUDE.md invariant 14).
	TenantSocket string
	// Image is the approved control room image, as a full image ID. It
	// runs Paperclip, its PostgreSQL and the start check.
	Image string
	// S3Image is the approved object store image (Versity S3 Gateway), as
	// a full image ID.
	S3Image string
	// PublicURL is the board's public URL. Empty means
	// http://127.0.0.1:<board port>.
	PublicURL string
	// ChatWebhookURL is the public origin of chat webhooks (spike 08).
	// Empty means none.
	ChatWebhookURL string
	// Autostart makes the user's service manager start the pod, so it
	// comes back after a reboot.
	Autostart bool
}

// PodHosts are the public host names of a control room's board and
// webhooks behind wsm's front door (ADR 0028). Empty means none: the board
// then knows itself only as http://127.0.0.1:<board port>.
type PodHosts struct {
	Board string `json:"board,omitempty"`
	Hook  string `json:"hook,omitempty"`
}

// hostName is a lowercase DNS name: labels of letters, digits and inner
// dashes, at most 253 bytes in all.
var hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// Validate checks that each set host is a lowercase DNS name.
func (h PodHosts) Validate() error {
	for _, f := range []struct{ name, v string }{{"board host", h.Board}, {"hook host", h.Hook}} {
		if f.v != "" && (len(f.v) > 253 || !hostName.MatchString(f.v)) {
			return fmt.Errorf("controlroom: %s %.80q is not a lowercase DNS name", f.name, f.v)
		}
	}
	return nil
}

// URLs returns the public URL and the chat webhook URL for PodConfig.
func (h PodHosts) URLs() (publicURL, chatWebhookURL string) {
	if h.Board != "" {
		publicURL = "https://" + h.Board
	}
	if h.Hook != "" {
		chatWebhookURL = "https://" + h.Hook
	}
	return publicURL, chatWebhookURL
}

// Unit is one Quadlet file in the control room user's unit directory.
type Unit struct {
	// Name is the file name, such as wsm-cr.pod.
	Name    string
	Content string
}

var (
	imageID = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// hostPath is what the tenant socket's path may hold.
	hostPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	// unitSafe is what a value in a unit may hold: no whitespace, quotes
	// or backslashes, no % (a systemd specifier) and no $ (a variable).
	unitSafe = regexp.MustCompile(`^[A-Za-z0-9._~:/@\[\]+=,-]+$`)
)

// ValidImageID reports whether id is a full image ID: 64 lowercase hex
// characters.
func ValidImageID(id string) bool { return imageID.MatchString(id) }

// checkURL accepts an http or https URL with a host and nothing after it.
func checkURL(name, s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" ||
		!unitSafe.MatchString(s) {
		return fmt.Errorf("controlroom: %s %q: want http(s)://host[:port] and nothing more", name, s)
	}
	return nil
}

func (c PodConfig) validate() error {
	if _, err := BoardPort(c.UID); err != nil {
		return err
	}
	if !hostPath.MatchString(c.TenantSocket) || filepath.Clean(c.TenantSocket) != c.TenantSocket {
		return fmt.Errorf("controlroom: tenant socket %q is not a clean absolute path", c.TenantSocket)
	}
	if !ValidImageID(c.Image) {
		return errors.New("controlroom: the control room image must be a full image ID")
	}
	if !ValidImageID(c.S3Image) {
		return errors.New("controlroom: the object store image must be a full image ID")
	}
	if c.PublicURL != "" {
		if err := checkURL("public URL", c.PublicURL); err != nil {
			return err
		}
	}
	if c.ChatWebhookURL != "" {
		if err := checkURL("chat webhook URL", c.ChatWebhookURL); err != nil {
			return err
		}
	}
	return nil
}

// unit writes one Quadlet file.
type unit struct{ b strings.Builder }

func newUnit(description string) *unit {
	u := &unit{}
	u.line("# Generated by wsm (ADR 0023). Do not edit.")
	u.line("[Unit]")
	u.line("Description=wsm control room%s", description)
	return u
}

func (u *unit) line(format string, args ...any) { fmt.Fprintf(&u.b, format+"\n", args...) }

func (u *unit) section(name string) {
	u.line("")
	u.line("[%s]", name)
}

// container writes the start of a [Container] section with the hardening
// every container of the pod gets: user 1000, no capabilities, no new
// privileges, a read-only root, the pod, and only an approved local image.
func (u *unit) container(name, image string) {
	u.section("Container")
	u.line("ContainerName=%s", name)
	u.line("Pod=%s.pod", PodName)
	u.line("Image=%s", image)
	u.line("Pull=never")
	u.line("User=1000")
	u.line("Group=1000")
	u.line("DropCapability=all")
	u.line("NoNewPrivileges=true")
	u.line("ReadOnly=true")
}

func (u *unit) secret(name, target string) {
	u.line("Secret=%s,type=env,target=%s", name, target)
}

// secretFile mounts a Podman secret as a read-only file owned by the
// container's user.
func (u *unit) secretFile(name, target string) {
	u.line("Secret=%s,type=mount,target=%s,uid=1000,gid=1000,mode=0400", name, target)
}

func (u *unit) env(pairs ...string) {
	for i := 0; i+1 < len(pairs); i += 2 {
		u.line("Environment=%s=%s", pairs[i], pairs[i+1])
	}
}

func (u *unit) limits(l limits) {
	u.line("PodmanArgs=--memory=%s --pids-limit=%d", l.memory, l.pids)
}

// startTimeout bounds a container's start. The first start of a container
// on the control room image remaps its layers: rootless Podman without
// overlay shifting copies and chowns the whole image (about 3 GB) for the
// pod's keep-id mapping, which took longer than systemd's default 90 s on
// the small VM. A start that times out deletes the half-made layer and
// begins again, so a short timeout never converges. On a host with a
// spinning, encrypted disk the copy ran at about 3 MB/s and outlasted
// 900 s every time (16 December 2026), so the bound is an hour.
const startTimeout = "TimeoutStartSec=3600"

func (u *unit) restart() {
	u.section("Service")
	u.line("Restart=always")
	u.line("RestartSec=5")
	u.line(startTimeout)
}

// s3Env is how Paperclip and the start check find the object store.
var s3Env = []string{
	"PAPERCLIP_STORAGE_PROVIDER", "s3",
	"PAPERCLIP_STORAGE_S3_BUCKET", s3Bucket,
	"PAPERCLIP_STORAGE_S3_REGION", s3Region,
	"PAPERCLIP_STORAGE_S3_ENDPOINT", fmt.Sprintf("http://127.0.0.1:%d", s3Port),
	"PAPERCLIP_STORAGE_S3_FORCE_PATH_STYLE", "true",
	"AWS_REQUEST_CHECKSUM_CALCULATION", "WHEN_REQUIRED",
	"AWS_RESPONSE_CHECKSUM_VALIDATION", "WHEN_REQUIRED",
}

// Units returns the control room's Quadlet units: the pod, its three
// volumes, and the containers for PostgreSQL, the object store, the start
// check and Paperclip. No unit holds a secret; the containers get theirs
// from the user's Podman secrets (PodmanSecrets).
func Units(c PodConfig) ([]Unit, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	port, _ := BoardPort(c.UID)
	publicURL := c.PublicURL
	if publicURL == "" {
		publicURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	}

	pod := newUnit("")
	pod.section("Pod")
	pod.line("PodName=%s", PodName)
	pod.line("Network=pasta")
	pod.line("PublishPort=127.0.0.1:%d:%d", port, BoardContainerPort)
	pod.line("UserNS=keep-id:uid=1000,gid=1000")
	if c.Autostart {
		pod.section("Install")
		pod.line("WantedBy=default.target")
	}

	volume := func(name string) Unit {
		u := &unit{}
		u.line("# Generated by wsm (ADR 0023). Do not edit.")
		u.line("[Volume]")
		u.line("VolumeName=%s", name)
		return Unit{name + ".volume", u.b.String()}
	}

	// PostgreSQL from the binaries in Paperclip's package; the start
	// script in the image creates the cluster once and listens only on the
	// pod's loopback. SIGINT is its fast shutdown, which does not wait for
	// Paperclip's connections to end.
	pg := newUnit(": PostgreSQL")
	pg.container(PostgresContainer, c.Image)
	pg.line("Volume=%s.volume:/pgdata", PostgresVolume)
	pg.secret(SecretDBPassword, "POSTGRES_PASSWORD")
	pg.line("Exec=/opt/wsm-cr/postgres.sh")
	pg.line("StopSignal=SIGINT")
	pg.limits(postgresLimits)
	pg.restart()

	// The object store's posix backend enforces conditional writes, which
	// Paperclip's run-log journal needs (spike 07).
	s3 := newUnit(": object store")
	s3.container(S3Container, c.S3Image)
	s3.line("Volume=%s.volume:/data", S3Volume)
	s3.secret(SecretS3KeyID, "ROOT_ACCESS_KEY_ID")
	s3.secret(SecretS3Secret, "ROOT_SECRET_ACCESS_KEY")
	s3.line("Exec=--port 127.0.0.1:%d --region %s --health /health posix /data", s3Port, s3Region)
	s3.limits(s3Limits)
	s3.restart()

	// The start check waits for both, creates Paperclip's bucket once and
	// checks the conditional writes. Paperclip starts only after it passed.
	check := newUnit(": start check")
	check.line("Requires=%s.service %s.service", PostgresContainer, S3Container)
	check.line("After=%s.service %s.service", PostgresContainer, S3Container)
	check.container(InitContainer, c.Image)
	check.secret(SecretS3KeyID, "AWS_ACCESS_KEY_ID")
	check.secret(SecretS3Secret, "AWS_SECRET_ACCESS_KEY")
	check.env(s3Env...)
	check.line("Exec=node /opt/wsm-cr/init.mjs")
	check.limits(initLimits)
	check.section("Service")
	check.line("Type=oneshot")
	check.line("RemainAfterExit=yes")
	check.line(startTimeout)

	// Paperclip as a Cloud stack (spike 07): authenticated with public
	// exposure, sign-up off, so only wsm's trusted headers get in, and
	// listening on the pod's address, which the pod publishes on the
	// host's loopback only. The managed config that locks it down is part
	// of the approved image.
	pc := newUnit(": Paperclip")
	pc.line("Requires=%s.service", InitContainer)
	pc.line("After=%s.service", InitContainer)
	pc.container(PaperclipContainer, c.Image)
	pc.line("Volume=%s.volume:/paperclip", PaperclipVolume)
	pc.line("Volume=%s:%s", c.TenantSocket, TenantSocketMount)
	pc.secret(SecretDatabaseURL, "DATABASE_URL")
	pc.secret(SecretMasterKey, "PAPERCLIP_SECRETS_MASTER_KEY")
	pc.secret(SecretS3KeyID, "AWS_ACCESS_KEY_ID")
	pc.secret(SecretS3Secret, "AWS_SECRET_ACCESS_KEY")
	pc.secret(SecretTenantToken, "PAPERCLIP_CLOUD_TENANT_SERVER_TOKEN")
	pc.secret(SecretAuthSecret, "BETTER_AUTH_SECRET")
	// The runner ingress (ADR 0035): the plugin worker reads the leaf and its
	// key from these fixed paths, and Paperclip's server, which dials the
	// ingress, trusts the control room's own CA.
	pc.secretFile(SecretIngressCA, IngressCAFile)
	pc.secretFile(SecretIngressCert, IngressCertFile)
	pc.secretFile(SecretIngressKey, IngressKeyFile)
	pc.env("NODE_EXTRA_CA_CERTS", IngressCAFile)
	pc.env(
		"PAPERCLIP_DEPLOYMENT_MODE", "authenticated",
		"PAPERCLIP_DEPLOYMENT_EXPOSURE", "public",
		"PAPERCLIP_AUTH_DISABLE_SIGN_UP", "true",
		"PAPERCLIP_BIND", "lan",
		"HOST", "0.0.0.0",
		"PAPERCLIP_MANAGED_RUNTIME_PUBLIC_URL", publicURL,
	)
	if c.ChatWebhookURL != "" {
		pc.env("PAPERCLIP_CHAT_WEBHOOK_PUBLIC_URL", c.ChatWebhookURL)
	}
	pc.env(s3Env...)
	pc.limits(paperclipLimits)
	pc.restart()

	return []Unit{
		{PodName + ".pod", pod.b.String()},
		volume(PaperclipVolume),
		volume(PostgresVolume),
		volume(S3Volume),
		{PostgresContainer + ".container", pg.b.String()},
		{S3Container + ".container", s3.b.String()},
		{InitContainer + ".container", check.b.String()},
		{PaperclipContainer + ".container", pc.b.String()},
	}, nil
}

// StatusUnits returns the user units of a control room's pod whose state
// the status call reports (ADR 0034): the pod service and the four
// containers, in this order.
func StatusUnits() []string {
	return []string{
		PodService,
		PostgresContainer + ".service",
		S3Container + ".service",
		InitContainer + ".service",
		PaperclipContainer + ".service",
	}
}
