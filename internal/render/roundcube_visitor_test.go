package render

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// roundcubeStandIn is as much of Roundcube as the plugin meets: the base
// class, the visitor's address and the two helpers that take a host and its
// socket options apart. It calls one hook with the arguments of the case and
// connects with what comes back, as Roundcube does.
const roundcubeStandIn = `<?php
error_reporting(E_ALL);
set_error_handler(function ($no, $msg) { fwrite(STDERR, $msg . "\n"); exit(1); });
$case = json_decode(stream_get_contents(STDIN), true);
class rcube_plugin {
    public $hooks = [];
    public function add_hook($name, $fn) { $this->hooks[$name] = $fn; }
}
class rcube_utils {
    public static function remote_addr() { global $case; return $case['visitor']; }
    public static function parse_host_uri($host) {
        $url = parse_url($host);
        return empty($url['host']) ? [$host, null, null] : [$url['host'], $url['scheme'] ?? null, $url['port'] ?? null];
    }
    public static function parse_socket_options(&$options, $host = null) {
        if (!empty($options) && array_key_exists($host, $options)) { $options = $options[$host]; }
    }
}
class rcube {
    public $config;
    public static function get_instance() { $r = new self; $r->config = $r; return $r; }
    public function get($name) { global $case; return $name === 'des_key' ? $case['key'] : null; }
}
require $argv[1];
$plugin = new monopanel_visitor;
$plugin->init();
$args = ($plugin->hooks[$case['hook']])($case['args']);
$from = '';
if ($case['port']) {
    $options = $args[$case['options']];
    unset($options['ssl']);
    $fp = stream_socket_client('127.0.0.1:' . $case['port'], $no, $msg, 5, STREAM_CLIENT_CONNECT, stream_context_create($options));
    $from = trim(fgets($fp));
}
echo json_encode(['args' => $args, 'from' => $from]);
`

type visitorCase struct {
	Hook    string         `json:"hook"`
	Args    map[string]any `json:"args"`
	Options string         `json:"options"`
	Visitor string         `json:"visitor"`
	Key     string         `json:"key"`
	Port    int            `json:"port"`
}

// Every visitor of the webmail is a client of their own to the mail server,
// for the mailbox, for sending and for the filters alike: they all used to
// come from 127.0.0.1, and the wrong passwords of one slowed down the rest.
func TestRoundcubeVisitorPlugin(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("no php here")
	}
	code, err := New("").Render("mail/roundcube_visitor.php.tmpl", RoundcubeVisitor{MailHost: "mail.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	plugin, driver := filepath.Join(dir, "monopanel_visitor.php"), filepath.Join(dir, "driver.php")
	for p, c := range map[string]string{plugin: code, driver: roundcubeStandIn} {
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The mail server's side: it tells each client the address it sees.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			c.Write([]byte(host + "\n")) //nolint:errcheck // the client's read fails the test
			c.Close()                    //nolint:errcheck // nothing left to say
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port

	const key = "abcdefghijklmnopqrstuvwx"
	run := func(c visitorCase) (map[string]any, string) {
		t.Helper()
		in, _ := json.Marshal(c)
		cmd := exec.Command(php, "-n", driver, plugin)
		cmd.Stdin = strings.NewReader(string(in))
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%+v: %v\n%s%s", c, err, stderr.String(), out)
		}
		var res struct {
			Args map[string]any `json:"args"`
			From string         `json:"from"`
		}
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return res.Args, res.From
	}
	imap := func(visitor, key string) string {
		t.Helper()
		_, from := run(visitorCase{Hook: "storage_connect", Args: map[string]any{"host": "mail.example.com", "socket_options": nil}, Options: "socket_options", Visitor: visitor, Key: key, Port: port})
		return from
	}

	alice := imap("203.0.113.7", key)
	if ip := net.ParseIP(alice).To4(); ip == nil || ip[0] != 127 || ip[1] == 0 || ip[1] == 255 {
		t.Fatalf("a visitor connects from %q, want an address of 127.0.0.0/8 outside the server's own 127.0.0.0/16", alice)
	}
	for name, c := range map[string]struct {
		visitor, key string
		same         bool
	}{
		"the same visitor again":            {"203.0.113.7", key, true},
		"the same one over an IPv6 socket":  {"::ffff:203.0.113.7", key, true},
		"their neighbour":                   {"203.0.113.8", key, false},
		"an IPv6 visitor":                   {"2001:db8:1::7", key, false},
		"the visitor of another webmail":    {"203.0.113.7", "x" + key[1:], false},
		"a program on this server, by curl": {"127.0.0.1", key, false},
	} {
		if from := imap(c.visitor, c.key); (from == alice) != c.same || !strings.HasPrefix(from, "127.") {
			t.Errorf("%s comes from %s, 203.0.113.7 from %s", name, from, alice)
		}
	}
	if a, b, c := imap("2001:db8:1::7", key), imap("2001:db8:1:ffff::8", key), imap("2001:db8:2::7", key); a != b || a == c {
		t.Errorf("IPv6 visitors of one /48 and of another: %s %s %s", a, b, c)
	}

	// Sending and the filters go by the same address, and the certificate
	// is checked against the name config.inc.php has, not 127.0.0.1.
	unverified := map[string]any{"ssl": map[string]any{"verify_peer": false}}
	for _, c := range []struct {
		hook, hostKey, optionsKey, host, want, peer string
		options                                     map[string]any
	}{
		{"storage_connect", "host", "socket_options", "mail.example.com", "127.0.0.1", "mail.example.com", nil},
		{"storage_connect", "host", "socket_options", "127.0.0.1", "127.0.0.1", "mail.example.com", nil}, // opened again: its own answer
		{"storage_connect", "host", "socket_options", "localhost", "127.0.0.1", "localhost", unverified},
		{"smtp_connect", "smtp_host", "smtp_conn_options", "tls://mail.example.com:587", "tls://127.0.0.1:587", "mail.example.com", nil},
		{"smtp_connect", "smtp_host", "smtp_conn_options", "tls://localhost:587", "tls://127.0.0.1:587", "localhost", unverified},
		{"managesieve_connect", "host", "socket_options", "tls://mail.example.com:4190", "tls://127.0.0.1:4190", "mail.example.com", nil},
		{"managesieve_connect", "host", "socket_options", "tls://localhost:4190", "tls://127.0.0.1:4190", "localhost", map[string]any{"localhost": unverified}},
	} {
		args, from := run(visitorCase{Hook: c.hook, Args: map[string]any{c.hostKey: c.host, c.optionsKey: c.options, "user": "ivan@example.com"}, Options: c.optionsKey, Visitor: "203.0.113.7", Key: key, Port: port})
		options, _ := args[c.optionsKey].(map[string]any)
		ssl, _ := options["ssl"].(map[string]any)
		if from != alice || args[c.hostKey] != c.want || ssl["peer_name"] != c.peer || args["user"] != "ivan@example.com" {
			t.Errorf("%s to %s: from %s (want %s), to %v (want %s), the certificate's name %v (want %s)", c.hook, c.host, from, alice, args[c.hostKey], c.want, ssl["peer_name"], c.peer)
		}
		if _, off := ssl["verify_peer"]; off != (c.options != nil) {
			t.Errorf("%s to %s: the options for the certificate came out as %v", c.hook, c.host, ssl)
		}
	}

	// Another server, set up by hand, and a run without a visitor are left
	// as they are.
	for _, c := range []visitorCase{
		{Hook: "storage_connect", Args: map[string]any{"host": "imap.example.net"}, Visitor: "203.0.113.7", Key: key},
		{Hook: "smtp_connect", Args: map[string]any{"smtp_host": "tls://mail.example.com.example.net:587"}, Visitor: "203.0.113.7", Key: key},
		{Hook: "storage_connect", Args: map[string]any{"host": "mail.example.com"}, Visitor: "", Key: key},
		{Hook: "storage_connect", Args: map[string]any{"host": "mail.example.com"}, Visitor: "203.0.113.7", Key: ""},
	} {
		args, _ := run(c)
		if got, want := len(args), len(c.Args); got != want || args["host"] != c.Args["host"] || args["smtp_host"] != c.Args["smtp_host"] {
			t.Errorf("%+v came out as %v", c, args)
		}
	}
}
