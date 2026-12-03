// Command serinus is the reference CLI for Serinus.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mig5/serinus/core/internal/api"
	"github.com/mig5/serinus/core/internal/bundle"
	"github.com/mig5/serinus/core/internal/hybrid"
	"github.com/mig5/serinus/core/internal/jcs"
	"github.com/mig5/serinus/core/internal/logstore"
	"github.com/mig5/serinus/core/internal/pow"
	"github.com/mig5/serinus/core/internal/statement"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "key":
		err = cmdKey(os.Args[2:])
	case "statement":
		err = cmdStatement(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "log":
		err = cmdLog(os.Args[2:])
	case "pow":
		err = cmdPow(os.Args[2:])
	case "mirror":
		err = cmdMirror(os.Args[2:])
	case "identity":
		err = cmdIdentity(os.Args[2:])
	case "trustee":
		err = cmdTrustee(os.Args[2:])
	case "coercion":
		err = cmdCoercion(os.Args[2:])
	case "trust":
		err = cmdTrust(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "serinus:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `serinus - warrant canary transparency client

  serinus init       --dir .serinus --org ID --name NAME --domain DOMAIN
  serinus key        generate|cert|pub ...
  serinus statement  build|sign ...
  serinus verify     --bundle B --root-pub R --log-pub L [--allow-unlogged]
  serinus log        keygen|serve ...
  serinus pow        solve --statement-hash H --bits N
  serinus mirror     build --bundles DIR --out DIR --mirror-key K --root-pub R [--log-pub L] [--static DIR]
  serinus identity   --dir .serinus --out web/static/.well-known/serinus.json
  serinus trustee    keygen --id ID --out trustee.key --pub trustee.pub.json
  serinus coercion   sos|open ...
  serinus trust      --root-pub R [--root-pub R2] [--log-pub L] --out pins.json [--browser-out trust.json]
`)
}

type config struct {
	Org      statement.Org `json:"org"`
	RootFP   string        `json:"root_fp"`
	RootPub  string        `json:"root_pub"`
	EpochPub string        `json:"epoch_pub"`
	KeyCert  string        `json:"key_cert"`
	EpochKey string        `json:"epoch_key"`
	KeyEpoch uint64        `json:"key_epoch"`
}

func passphrase() (string, error) {
	if p := os.Getenv("SERINUS_PASSPHRASE"); p != "" {
		return p, nil
	}
	return "", errors.New("SERINUS_PASSPHRASE is required")
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", ".serinus", "config directory")
	org := fs.String("org", "", "organisation id")
	name := fs.String("name", "", "display name")
	domain := fs.String("domain", "", "canonical domain")
	jurisdiction := fs.String("jurisdiction", "", "optional jurisdiction")
	_ = fs.Parse(args)
	if *org == "" || *name == "" || *domain == "" {
		return errors.New("--org, --name and --domain are required")
	}
	pass, err := passphrase()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	root, err := hybrid.Generate("root", 0, hybrid.AlgMLDSA87)
	if err != nil {
		return err
	}
	epoch, err := hybrid.Generate("epoch", 1, hybrid.AlgMLDSA65)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	cert, err := hybrid.SignKeyCert(root, epoch.Public(), now.Format(time.RFC3339), now.AddDate(1, 0, 0).Format(time.RFC3339))
	if err != nil {
		return err
	}
	rootFP, _ := root.Public().KeyID()
	if err := hybrid.SaveKey(filepath.Join(*dir, "root.key"), pass, root); err != nil {
		return err
	}
	if err := hybrid.SaveKey(filepath.Join(*dir, "epoch.key"), pass, epoch); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*dir, "root.pub.json"), root.Public()); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*dir, "epoch.pub.json"), epoch.Public()); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*dir, "key-cert.json"), cert); err != nil {
		return err
	}
	c := config{Org: statement.Org{ID: *org, Name: *name, Domain: *domain, Jurisdiction: *jurisdiction, RootFP: rootFP},
		RootFP: rootFP, RootPub: "root.pub.json", EpochPub: "epoch.pub.json", KeyCert: "key-cert.json",
		EpochKey: "epoch.key", KeyEpoch: 1}
	if err := writeJSON(filepath.Join(*dir, "config.json"), c); err != nil {
		return err
	}
	fmt.Printf("initialised %s\nroot_fp %s\n", *dir, rootFP)
	return nil
}

func cmdKey(args []string) error {
	if len(args) == 0 {
		return errors.New("key subcommand required")
	}
	switch args[0] {
	case "generate":
		fs := flag.NewFlagSet("key generate", flag.ExitOnError)
		role := fs.String("role", "epoch", "key role")
		epoch := fs.Uint64("epoch", 1, "key epoch")
		params := fs.String("params", hybrid.AlgMLDSA65, "ML-DSA parameter set")
		out := fs.String("out", "", "key file")
		_ = fs.Parse(args[1:])
		if *out == "" {
			return errors.New("--out is required")
		}
		pass, err := passphrase()
		if err != nil {
			return err
		}
		k, err := hybrid.Generate(*role, *epoch, *params)
		if err != nil {
			return err
		}
		if err := hybrid.SaveKey(*out, pass, k); err != nil {
			return err
		}
		id, _ := k.Public().KeyID()
		fmt.Println(id)
		return nil
	case "pub":
		fs := flag.NewFlagSet("key pub", flag.ExitOnError)
		in := fs.String("key", "", "private key")
		out := fs.String("out", "", "public key json")
		_ = fs.Parse(args[1:])
		if *in == "" || *out == "" {
			return errors.New("--key and --out are required")
		}
		pass, err := passphrase()
		if err != nil {
			return err
		}
		k, err := hybrid.LoadKey(*in, pass)
		if err != nil {
			return err
		}
		return writeJSON(*out, k.Public())
	case "cert":
		fs := flag.NewFlagSet("key cert", flag.ExitOnError)
		root := fs.String("root", "", "root key")
		child := fs.String("child", "", "child key")
		notBefore := fs.String("not-before", "", "RFC3339")
		notAfter := fs.String("not-after", "", "RFC3339")
		out := fs.String("out", "", "certificate json")
		_ = fs.Parse(args[1:])
		if *root == "" || *child == "" || *out == "" {
			return errors.New("--root, --child and --out are required")
		}
		pass, err := passphrase()
		if err != nil {
			return err
		}
		rk, err := hybrid.LoadKey(*root, pass)
		if err != nil {
			return err
		}
		ck, err := hybrid.LoadKey(*child, pass)
		if err != nil {
			return err
		}
		if *notBefore == "" {
			*notBefore = time.Now().UTC().Format(time.RFC3339)
		}
		if *notAfter == "" {
			*notAfter = time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)
		}
		c, err := hybrid.SignKeyCert(rk, ck.Public(), *notBefore, *notAfter)
		if err != nil {
			return err
		}
		return writeJSON(*out, c)
	default:
		return fmt.Errorf("unknown key subcommand %q", args[0])
	}
}

func cmdStatement(args []string) error {
	if len(args) == 0 {
		return errors.New("statement subcommand required")
	}
	switch args[0] {
	case "build":
		return statementBuild(args[1:])
	case "sign":
		return statementSign(args[1:])
	default:
		return fmt.Errorf("unknown statement subcommand %q", args[0])
	}
}

func loadConfig(path string) (config, error) {
	var c config
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	return c, nil
}

func statementBuild(args []string) error {
	fs := flag.NewFlagSet("statement build", flag.ExitOnError)
	dir := fs.String("dir", ".serinus", "config directory")
	seq := fs.Uint64("seq", 1, "sequence")
	previous := fs.String("previous", "", "previous statement hash")
	period := fs.Int64("period", 2592000, "cadence period in seconds")
	grace := fs.Int64("grace", 259200, "grace in seconds")
	state := fs.String("state", "normal", "normal|degraded|duress|retired")
	notes := fs.String("notes", "", "human-readable notes")
	out := fs.String("out", "statement.json", "unsigned statement")
	drandRound := fs.Uint64("drand-round", 0, "drand round (fetched if zero)")
	drandRandom := fs.String("drand-randomness", "", "drand randomness (fetched if empty)")
	drandSig := fs.String("drand-signature", "", "drand signature (fetched if empty)")
	btcHeight := fs.Int64("bitcoin-height", 0, "bitcoin height (fetched if zero)")
	btcHash := fs.String("bitcoin-hash", "", "bitcoin block hash (fetched if empty)")
	sosPath := fs.String("sos", "", "coercion SOS file from 'serinus coercion sos'")
	duressKey := fs.String("duress-key", "", "duress key fingerprint")
	policyHash := fs.String("policy-hash", "", "coercion policy hash")
	_ = fs.Parse(args)
	c, err := loadConfig(filepath.Join(*dir, "config.json"))
	if err != nil {
		return err
	}
	epochPub, err := loadPublic(filepath.Join(*dir, c.EpochPub))
	if err != nil {
		return err
	}
	epochID, err := epochPub.KeyID()
	if err != nil {
		return err
	}
	if *drandRandom == "" || *drandSig == "" || *drandRound == 0 {
		r, rnd, sig, err := fetchDrand()
		if err != nil {
			return err
		}
		*drandRound, *drandRandom, *drandSig = r, rnd, sig
	}
	if *btcHash == "" || *btcHeight == 0 {
		h, hash, srcs, err := fetchBitcoin()
		if err != nil {
			return err
		}
		*btcHeight, *btcHash = h, hash
		_ = srcs
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	var prev *string
	if *seq > 1 {
		if *previous == "" {
			return errors.New("--previous is required for sequence > 1")
		}
		prev = previous
	}
	s := statement.Statement{
		Schema: statement.Schema, HashAlgorithm: statement.HashAlgorithm,
		Org: c.Org, Key: statement.KeyRef{ID: epochID, Role: "epoch", Epoch: c.KeyEpoch},
		Sequence: *seq, Previous: prev, IssuedAt: now.Format(time.RFC3339Nano),
		Cadence: statement.Cadence{PeriodSeconds: *period, Deadline: now.Add(time.Duration(*period) * time.Second).Format(time.RFC3339Nano), GraceSeconds: *grace},
		State:   *state, Notes: *notes,
		Assertions: map[string]any{"no_secret_order": true, "no_key_disclosure": true, "no_backdoor": true},
		Freshness: statement.Freshness{
			Drand:     statement.Drand{Chain: drandChain, Round: *drandRound, Randomness: *drandRandom, Signature: *drandSig},
			Bitcoin:   []statement.BitcoinAnchor{{Height: *btcHeight, Hash: *btcHash, Source: "https://mempool.space"}, {Height: *btcHeight, Hash: *btcHash, Source: "https://blockstream.info"}},
			Challenge: statement.ComputeChallenge(prev, *drandRandom, *btcHash, now.Format(time.RFC3339Nano)),
		},
		Coercion: statement.Coercion{PolicyHash: *policyHash, DuressKey: *duressKey},
	}
	if *sosPath != "" {
		var sos struct {
			Binding  string              `json:"binding"`
			Trustees []hybrid.TrusteeKey `json:"trustees"`
			SOS      []statement.SOS     `json:"sos"`
		}
		raw, err := os.ReadFile(*sosPath)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &sos); err != nil {
			return err
		}
		wantBinding := s.Org.RootFP + ":" + strconv.FormatUint(s.Sequence, 10)
		if sos.Binding != wantBinding {
			return fmt.Errorf("SOS binding %q does not match statement %q", sos.Binding, wantBinding)
		}
		s.Coercion.Trustees = sos.Trustees
		s.Coercion.SOS = sos.SOS
	}
	if err := s.Validate(); err != nil {
		return err
	}
	return writeJSON(*out, s)
}

func statementSign(args []string) error {
	fs := flag.NewFlagSet("statement sign", flag.ExitOnError)
	dir := fs.String("dir", ".serinus", "config directory")
	in := fs.String("statement", "statement.json", "unsigned statement")
	out := fs.String("out", "bundle.json", "output bundle")
	powBits := fs.Int("pow-bits", 0, "solve proof of work with this difficulty")
	_ = fs.Parse(args)
	c, err := loadConfig(filepath.Join(*dir, "config.json"))
	if err != nil {
		return err
	}
	pass, err := passphrase()
	if err != nil {
		return err
	}
	key, err := hybrid.LoadKey(filepath.Join(*dir, c.EpochKey), pass)
	if err != nil {
		return err
	}
	root, err := loadPublic(filepath.Join(*dir, c.RootPub))
	if err != nil {
		return err
	}
	cert, err := loadCert(filepath.Join(*dir, c.KeyCert))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	s, err := statement.Decode(raw)
	if err != nil {
		return err
	}
	sigs, err := s.Sign(key)
	if err != nil {
		return err
	}
	b := bundle.Bundle{Schema: bundle.Schema, Statement: s, Root: &root, KeyChain: []hybrid.KeyCert{cert}, Signatures: sigs}
	if err := b.Verify(root, nil); err != nil {
		return fmt.Errorf("self-check: %w", err)
	}
	if *powBits > 0 {
		h, _ := s.Hash()
		p, err := pow.Solve(h, *powBits)
		if err != nil {
			return err
		}
		b.Pow = &p
	}
	return writeJSON(*out, b)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	file := fs.String("bundle", "", "bundle file")
	rootPath := fs.String("root-pub", "", "pinned root public key")
	logPath := fs.String("log-pub", "", "pinned log public key (required unless --allow-unlogged)")
	allowUnlogged := fs.Bool("allow-unlogged", false, "verify signatures only, without a log receipt")
	_ = fs.Parse(args)
	if *file == "" || *rootPath == "" {
		return errors.New("--bundle and --root-pub are required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	b, err := bundle.Decode(raw)
	if err != nil {
		return err
	}
	root, err := loadPublic(*rootPath)
	if err != nil {
		return err
	}
	if !*allowUnlogged && *logPath == "" {
		return errors.New("--log-pub is required to verify log inclusion (or pass --allow-unlogged)")
	}
	if !*allowUnlogged && b.Receipt == nil {
		return errors.New("bundle has no log receipt (or pass --allow-unlogged)")
	}
	var logPub *hybrid.Public
	if *logPath != "" {
		p, err := loadPublic(*logPath)
		if err != nil {
			return err
		}
		logPub = &p
	}
	if err := b.Verify(root, logPub); err != nil {
		return err
	}
	h, _ := b.Statement.Hash()
	if *allowUnlogged {
		fmt.Printf("SIGNATURES VALID (log inclusion not checked; --allow-unlogged)\norg %s\nsequence %d\nstatement %s\nstate %s\n", b.Statement.Org.ID, b.Statement.Sequence, h, b.Statement.State)
		return nil
	}
	fmt.Printf("VALID\norg %s\nsequence %d\nstatement %s\nstate %s\n", b.Statement.Org.ID, b.Statement.Sequence, h, b.Statement.State)
	return nil
}

func cmdLog(args []string) error {
	if len(args) == 0 {
		return errors.New("log subcommand required")
	}
	switch args[0] {
	case "keygen":
		fs := flag.NewFlagSet("log keygen", flag.ExitOnError)
		out := fs.String("out", "log.key", "hybrid log key")
		noteKey := fs.String("note-key", "tessera-note.key", "Tessera C2SP note private key")
		notePub := fs.String("note-pub", "tessera-note.pub.json", "Tessera C2SP note verifier key")
		origin := fs.String("origin", "serinus.example/log", "log origin")
		_ = fs.Parse(args[1:])
		pass, err := passphrase()
		if err != nil {
			return err
		}
		k, err := hybrid.Generate("log", 0, hybrid.AlgMLDSA44)
		if err != nil {
			return err
		}
		if err := hybrid.SaveKey(*out, pass, k); err != nil {
			return err
		}
		vkey, err := logstore.GenerateNoteKey(*noteKey, *origin)
		if err != nil {
			return err
		}
		if err := writeJSON(*notePub, map[string]any{
			"schema": "serinus/log-note-key/1", "origin": *origin, "note_key": vkey,
		}); err != nil {
			return err
		}
		id, _ := k.Public().KeyID()
		fmt.Printf("hybrid %s\nnote %s\n", id, vkey)
		return nil
	case "serve":
		fs := flag.NewFlagSet("log serve", flag.ExitOnError)
		dir := fs.String("dir", "data/log", "log directory")
		bundles := fs.String("bundles", "data/bundles", "bundle and sidecar directory")
		origin := fs.String("origin", "serinus.example/log", "log origin")
		keyPath := fs.String("key", "log.key", "hybrid log private key")
		noteKey := fs.String("note-key", "tessera-note.key", "Tessera C2SP note private key")
		backend := fs.String("backend", "auto", "auto|tessera|reference")
		addr := fs.String("addr", ":8080", "listen address")
		hosted := fs.Bool("hosted", false, "require proof of work")
		powBits := fs.Int("pow-bits", 22, "required proof of work bits")
		var trustedProxies stringList
		fs.Var(&trustedProxies, "trusted-proxy", "trust X-Real-IP/X-Forwarded-For from this CIDR (repeatable)")
		_ = fs.Parse(args[1:])
		pass, err := passphrase()
		if err != nil {
			return err
		}
		key, err := hybrid.LoadKey(*keyPath, pass)
		if err != nil {
			return err
		}
		ctx := context.Background()
		var ledger logstore.Log
		var tiles logstore.TileReader
		var useTessera bool
		switch *backend {
		case "tessera":
			useTessera = true
		case "reference":
			useTessera = false
		case "auto":
			tesseraState := fileExists(filepath.Join(*dir, "checkpoint")) || fileExists(filepath.Join(*dir, "tile"))
			refState := fileExists(filepath.Join(*dir, "entries.jsonl"))
			if tesseraState && !fileExists(*noteKey) {
				return errors.New("existing Tessera log found but note key is missing")
			}
			if refState && fileExists(*noteKey) {
				return errors.New("both reference and Tessera state found; choose --backend explicitly")
			}
			useTessera = fileExists(*noteKey)
		default:
			return fmt.Errorf("unknown backend %q (want auto|tessera|reference)", *backend)
		}
		if useTessera {
			tlog, err := logstore.OpenTessera(ctx, *dir, *bundles, *origin, *noteKey, key)
			if err != nil {
				return err
			}
			defer func() { _ = tlog.Close(context.Background()) }()
			ledger, tiles = tlog, tlog
		} else {
			l, err := logstore.Open(*dir, *origin, key)
			if err != nil {
				return err
			}
			ledger = l
		}
		srv := &api.Server{Log: ledger, Tiles: tiles, LogPub: key.Public(), BundleDir: *bundles, Hosted: *hosted, PowBits: *powBits}
		if err := srv.SetTrustedProxies(trustedProxies); err != nil {
			return err
		}
		slog.Info("serinus log listening", "addr", *addr, "origin", *origin, "hosted", *hosted, "tessera", useTessera)
		server := &http.Server{
			Addr: *addr, Handler: srv.Handler(),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second,
			MaxHeaderBytes: 64 << 10,
		}
		return server.ListenAndServe()
	default:
		return fmt.Errorf("unknown log subcommand %q", args[0])
	}
}

func cmdPow(args []string) error {
	if len(args) == 0 || args[0] != "solve" {
		return errors.New("pow solve required")
	}
	fs := flag.NewFlagSet("pow solve", flag.ExitOnError)
	hash := fs.String("statement-hash", "", "statement hash")
	bits := fs.Int("bits", 22, "difficulty")
	_ = fs.Parse(args[1:])
	if *hash == "" {
		return errors.New("--statement-hash is required")
	}
	p, err := pow.Solve(*hash, *bits)
	if err != nil {
		return err
	}
	return writeJSON("", p)
}

func cmdMirror(args []string) error {
	if len(args) == 0 || args[0] != "build" {
		return errors.New("mirror build required")
	}
	fs := flag.NewFlagSet("mirror build", flag.ExitOnError)
	bundlesDir := fs.String("bundles", "data/bundles", "bundle directory")
	out := fs.String("out", "mirror", "output directory")
	keyPath := fs.String("mirror-key", "mirror.key", "mirror signing key")
	static := fs.String("static", "", "optional static app directory")
	logPubPath := fs.String("log-pub", "", "optional pinned log public key for receipt verification")
	allowUnverified := fs.Bool("allow-unverified", false, "publish structurally valid bundles without cryptographic verification")
	var rootPaths stringList
	fs.Var(&rootPaths, "root-pub", "pinned organisation root public key (repeatable)")
	_ = fs.Parse(args[1:])
	pass, err := passphrase()
	if err != nil {
		return err
	}
	key, err := hybrid.LoadKey(*keyPath, pass)
	if err != nil {
		return err
	}
	roots := map[string]hybrid.Public{}
	for _, path := range rootPaths {
		root, err := loadPublic(path)
		if err != nil {
			return fmt.Errorf("root-pub %s: %w", path, err)
		}
		id, err := root.KeyID()
		if err != nil {
			return err
		}
		roots[id] = root
	}
	var logPub *hybrid.Public
	if *logPubPath != "" {
		lp, err := loadPublic(*logPubPath)
		if err != nil {
			return err
		}
		logPub = &lp
	}
	entries, err := os.ReadDir(*bundlesDir)
	if err != nil {
		return err
	}
	type latest struct {
		RootFP        string  `json:"root_fp"`
		OrgID         string  `json:"org_id"`
		Domain        string  `json:"domain"`
		Sequence      uint64  `json:"sequence"`
		StatementHash string  `json:"statement_hash"`
		State         string  `json:"state"`
		IssuedAt      string  `json:"issued_at"`
		Previous      *string `json:"previous"`
		Deadline      string  `json:"deadline"`
		PeriodSeconds int64   `json:"period_seconds"`
		GraceSeconds  int64   `json:"grace_seconds"`
		Bundle        string  `json:"bundle"`
	}
	byOrg := map[string]latest{}
	if err := os.MkdirAll(filepath.Join(*out, "bundles"), 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(*bundlesDir, e.Name()))
		if err != nil {
			return err
		}
		b, err := bundle.Decode(raw)
		if err != nil {
			return err
		}
		if !*allowUnverified {
			if len(roots) == 0 {
				return errors.New("mirror build requires at least one --root-pub (or --allow-unverified)")
			}
			if logPub == nil {
				return errors.New("mirror build requires --log-pub (or --allow-unverified)")
			}
			root, ok := roots[b.Statement.Org.RootFP]
			if !ok {
				return fmt.Errorf("bundle %s: no pinned root for %s", e.Name(), b.Statement.Org.RootFP)
			}
			if logPub != nil && b.Receipt == nil {
				return fmt.Errorf("bundle %s: has no log receipt (or pass --allow-unverified)", e.Name())
			}
			if err := b.Verify(root, logPub); err != nil {
				return fmt.Errorf("bundle %s: %w", e.Name(), err)
			}
		}
		h, _ := b.Statement.Hash()
		cp := filepath.Join(*out, "bundles", e.Name())
		if err := os.WriteFile(cp, raw, 0o644); err != nil {
			return err
		}
		cur, ok := byOrg[b.Statement.Org.RootFP]
		if !ok || b.Statement.Sequence > cur.Sequence {
			byOrg[b.Statement.Org.RootFP] = latest{RootFP: b.Statement.Org.RootFP, OrgID: b.Statement.Org.ID,
				Domain: b.Statement.Org.Domain, Sequence: b.Statement.Sequence, StatementHash: h,
				State: b.Statement.State, IssuedAt: b.Statement.IssuedAt, Previous: b.Statement.Previous,
				Deadline: b.Statement.Cadence.Deadline, PeriodSeconds: b.Statement.Cadence.PeriodSeconds,
				GraceSeconds: b.Statement.Cadence.GraceSeconds, Bundle: "bundles/" + e.Name()}
		}
	}
	all := make([]latest, 0, len(byOrg))
	for _, v := range byOrg {
		all = append(all, v)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].RootFP < all[j].RootFP })
	shards := map[string][]latest{}
	for _, v := range all {
		k := v.RootFP
		if len(k) > 9 {
			k = k[7:9]
		}
		shards[k] = append(shards[k], v)
	}
	if err := os.MkdirAll(filepath.Join(*out, "index"), 0o755); err != nil {
		return err
	}
	for k, v := range shards {
		raw, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(filepath.Join(*out, "index", k+".json"), raw, 0o644); err != nil {
			return err
		}
	}
	allRaw, _ := json.MarshalIndent(all, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "index", "all.json"), allRaw, 0o644); err != nil {
		return err
	}
	manifest := map[string]any{
		"schema": "serinus/mirror/1", "generated_at": time.Now().UTC().Format(time.RFC3339Nano),
		"organisations": all,
	}
	raw, err := jcs.Marshal(manifest)
	if err != nil {
		return err
	}
	env := map[string]any{"schema": "serinus/mirror-envelope/1", "manifest": manifest}
	sigs, err := hybrid.Sign(key, "serinus/v1/mirror", raw)
	if err != nil {
		return err
	}
	env["signatures"] = sigs
	if err := os.MkdirAll(filepath.Join(*out, ".well-known", "serinus"), 0o755); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*out, ".well-known", "serinus", "mirror.json"), env); err != nil {
		return err
	}
	if *static != "" {
		if err := copyTree(*static, filepath.Join(*out, "app")); err != nil {
			return err
		}
	}
	fmt.Printf("mirror built: %d organisations\n", len(all))
	return nil
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func cmdTrust(args []string) error {
	fs := flag.NewFlagSet("trust", flag.ExitOnError)
	out := fs.String("out", "trusted_roots.json", "indexer pin file")
	browserOut := fs.String("browser-out", "", "optional browser trust.json")
	logPath := fs.String("log-pub", "", "log public key")
	mirrorPath := fs.String("mirror-pub", "", "optional mirror public key")
	var rootPaths stringList
	fs.Var(&rootPaths, "root-pub", "organisation root public key (repeatable)")
	_ = fs.Parse(args)
	if len(rootPaths) == 0 {
		return errors.New("at least one --root-pub is required")
	}
	roots := map[string]any{}
	for _, path := range rootPaths {
		pub, err := loadPublic(path)
		if err != nil {
			return err
		}
		id, err := pub.KeyID()
		if err != nil {
			return err
		}
		roots[id] = pub
	}
	doc := map[string]any{"roots": roots}
	if *logPath != "" {
		lp, err := loadPublic(*logPath)
		if err != nil {
			return err
		}
		doc["log"] = lp
	}
	if err := writeJSON(*out, doc); err != nil {
		return err
	}
	if *browserOut != "" {
		if *logPath == "" || *mirrorPath == "" {
			return errors.New("--browser-out requires --log-pub and --mirror-pub (refusing to write null pins)")
		}
		lp, err := loadPublic(*logPath)
		if err != nil {
			return err
		}
		mp, err := loadPublic(*mirrorPath)
		if err != nil {
			return err
		}
		bt := map[string]any{"log_key": lp, "mirror_key": mp, "roots": roots}
		if err := writeJSON(*browserOut, bt); err != nil {
			return err
		}
	}
	return nil
}

func cmdTrustee(args []string) error {
	if len(args) == 0 || args[0] != "keygen" {
		return errors.New("trustee keygen required")
	}
	fs := flag.NewFlagSet("trustee keygen", flag.ExitOnError)
	id := fs.String("id", "", "trustee id")
	out := fs.String("out", "trustee.key", "encrypted private key")
	pub := fs.String("pub", "trustee.pub.json", "public key")
	_ = fs.Parse(args[1:])
	if *id == "" {
		return errors.New("--id is required")
	}
	pass, err := passphrase()
	if err != nil {
		return err
	}
	tk, priv, err := hybrid.NewTrusteeKey(*id)
	if err != nil {
		return err
	}
	if err := hybrid.SaveHPKEPrivateFile(*out, pass, priv); err != nil {
		return err
	}
	return writeJSON(*pub, tk)
}

func cmdCoercion(args []string) error {
	if len(args) == 0 {
		return errors.New("coercion subcommand required")
	}
	switch args[0] {
	case "sos":
		fs := flag.NewFlagSet("coercion sos", flag.ExitOnError)
		message := fs.String("message", "", "private message to trustees")
		out := fs.String("out", "sos.json", "output")
		binding := fs.String("binding", "", "statement binding context (org root_fp:sequence)")
		var trustees stringList
		fs.Var(&trustees, "trustee", "id:public-key (repeatable)")
		_ = fs.Parse(args[1:])
		if *message == "" || len(trustees) == 0 || *binding == "" {
			return errors.New("--message, --binding and at least one --trustee are required")
		}
		type trustee struct {
			ID     string `json:"id"`
			Public string `json:"hpke_pub"`
		}
		var pubs []trustee
		var sos []statement.SOS
		for _, t := range trustees {
			parts := strings.SplitN(t, ":", 2)
			if len(parts) != 2 {
				return fmt.Errorf("trustee must be id:public-key: %q", t)
			}
			ct, err := hybrid.SealSOS(parts[1], "serinus/duress/v1\x00"+*binding, []byte(*message))
			if err != nil {
				return err
			}
			pubs = append(pubs, trustee{ID: parts[0], Public: parts[1]})
			sos = append(sos, statement.SOS{Trustee: parts[0], Ciphertext: ct})
		}
		return writeJSON(*out, map[string]any{"schema": "serinus/sos/1", "binding": *binding, "trustees": pubs, "sos": sos})
	case "open":
		fs := flag.NewFlagSet("coercion open", flag.ExitOnError)
		keyPath := fs.String("key", "", "trustee private key")
		id := fs.String("id", "", "trustee id")
		sosPath := fs.String("sos", "sos.json", "SOS file")
		binding := fs.String("binding", "", "statement binding context (org root_fp:sequence)")
		out := fs.String("out", "", "output message file")
		_ = fs.Parse(args[1:])
		if *keyPath == "" || *id == "" || *binding == "" {
			return errors.New("--key, --id and --binding are required")
		}
		pass, err := passphrase()
		if err != nil {
			return err
		}
		priv, err := hybrid.LoadHPKEPrivateFile(*keyPath, pass)
		if err != nil {
			return err
		}
		_ = priv
		raw, err := os.ReadFile(*sosPath)
		if err != nil {
			return err
		}
		var doc struct {
			SOS []statement.SOS `json:"sos"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		for _, s := range doc.SOS {
			if s.Trustee != *id {
				continue
			}
			plain, err := hybrid.OpenSOSFile(*keyPath, pass, "serinus/duress/v1\x00"+*binding, s.Ciphertext)
			if err != nil {
				return err
			}
			if *out == "" {
				fmt.Println(string(plain))
				return nil
			}
			return os.WriteFile(*out, plain, 0o600)
		}
		return fmt.Errorf("no SOS for trustee %q", *id)
	default:
		return fmt.Errorf("unknown coercion subcommand %q", args[0])
	}
}

func cmdIdentity(args []string) error {
	fs := flag.NewFlagSet("identity", flag.ExitOnError)
	dir := fs.String("dir", ".serinus", "config directory")
	out := fs.String("out", "web/static/.well-known/serinus.json", "identity output")
	_ = fs.Parse(args)
	c, err := loadConfig(filepath.Join(*dir, "config.json"))
	if err != nil {
		return err
	}
	return writeJSON(*out, map[string]any{
		"schema": "serinus/identity/1", "root_fp": c.RootFP,
		"domain": c.Org.Domain, "org_id": c.Org.ID, "name": c.Org.Name,
	})
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func loadPublic(path string) (hybrid.Public, error) {
	var p hybrid.Public
	raw, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	return p, nil
}

func loadCert(path string) (hybrid.KeyCert, error) {
	var c hybrid.KeyCert
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	return c, nil
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if path == "" {
		_, err = os.Stdout.Write(raw)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

const drandChain = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"

func fetchDrand() (uint64, string, string, error) {
	resp, err := http.Get("https://api.drand.sh/" + drandChain + "/public/latest")
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, "", "", fmt.Errorf("drand: %s", resp.Status)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var v struct {
		Round      uint64 `json:"round"`
		Randomness string `json:"randomness"`
		Signature  string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, "", "", err
	}
	return v.Round, v.Randomness, v.Signature, nil
}

func fetchBitcoin() (int64, string, []string, error) {
	srcs := []string{"https://mempool.space", "https://blockstream.info"}
	var height int64
	var hash string
	for i, s := range srcs {
		hraw, err := http.Get(s + "/api/blocks/tip/height")
		if err != nil {
			return 0, "", nil, err
		}
		hbody, _ := io.ReadAll(io.LimitReader(hraw.Body, 64))
		hraw.Body.Close()
		h, err := strconv.ParseInt(strings.TrimSpace(string(hbody)), 10, 64)
		if err != nil {
			return 0, "", nil, err
		}
		braw, err := http.Get(fmt.Sprintf("%s/api/block-height/%d", s, h))
		if err != nil {
			return 0, "", nil, err
		}
		bbody, _ := io.ReadAll(io.LimitReader(braw.Body, 128))
		braw.Body.Close()
		bh := strings.TrimSpace(string(bbody))
		if i == 0 {
			height, hash = h, bh
		} else if h != height || bh != hash {
			return 0, "", nil, errors.New("bitcoin sources disagree")
		}
	}
	return height, hash, srcs, nil
}

func copyTree(src, dst string) error {
	if existing, err := os.Lstat(dst); err == nil && existing.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked destination root %s", dst)
	}
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		cleanRel, err := filepath.Rel(dst, target)
		if err != nil || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("refusing path outside mirror output: %s", target)
		}
		cur := dst
		for _, part := range strings.Split(cleanRel, string(os.PathSeparator)) {
			cur = filepath.Join(cur, part)
			if existing, err := os.Lstat(cur); err == nil {
				if existing.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("refusing to write through symlink %s", cur)
				}
				if cur != target && !existing.IsDir() {
					return fmt.Errorf("refusing non-directory component %s", cur)
				}
			}
		}
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}
