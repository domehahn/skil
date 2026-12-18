package cli

import (
	"errors"
	"fmt"

	"github.com/domehahn/skil/internal/revocation"
)

func (a *App) revoke(args []string) int {
	if len(args) == 0 {
		return a.inputError(errors.New("revoke requires a subcommand: init, add or check"))
	}

	switch args[0] {
	case "init":
		return a.revokeInit(args[1:])
	case "add":
		return a.revokeAdd(args[1:])
	case "check":
		return a.revokeCheck(args[1:])
	default:
		return a.inputError(fmt.Errorf("unknown revoke subcommand %q", args[0]))
	}
}

func (a *App) revokeInit(args []string) int {
	fs := newFlags("revoke init", a.Err)
	regPath := fs.String("registry", ".skil/revocations.json", "revocation registry path (must not exist)")
	if code := parse(fs, args, 0); code != ExitOK {
		return code
	}
	if err := revocation.Init(*regPath); err != nil {
		return a.inputError(err)
	}
	fmt.Fprintf(a.Out, "Created an empty revocation registry %s\n", *regPath)
	return ExitOK
}

func (a *App) revokeAdd(args []string) int {
	fs := newFlags("revoke add", a.Err)
	regPath := fs.String("registry", ".skil/revocations.json", "revocation registry path")
	reason := fs.String("reason", "Revoked by security operator", "revocation reason")

	if code := parse(fs, args, 1); code != ExitOK {
		return code
	}

	digest := fs.Arg(0)
	if err := revocation.RevokeDigest(*regPath, digest, *reason); err != nil {
		return a.inputError(err)
	}

	fmt.Fprintf(a.Out, "Successfully revoked attestation digest %q in %s\n", digest, *regPath)
	return ExitOK
}

func (a *App) revokeCheck(args []string) int {
	fs := newFlags("revoke check", a.Err)
	regPath := fs.String("registry", ".skil/revocations.json", "revocation registry path (a missing, malformed or stale registry is an error, never \"not revoked\")")
	maxAge := fs.Duration("max-age", 0, "require the registry's updated_at to be at most this old (0: no freshness requirement)")
	production := fs.Bool("production", false, "production check: requires --max-age > 0 (stale revocation state is unknown state)")

	if code := parse(fs, args, 1); code != ExitOK {
		return code
	}
	if *production && *maxAge <= 0 {
		return a.inputError(errors.New("--production requires --max-age > 0: a revocation registry of unknown age cannot establish that nothing is revoked"))
	}

	digest := fs.Arg(0)
	revoked, reason, err := revocation.IsRevokedWithOptions(*regPath, digest, revocation.CheckOptions{MaxAge: *maxAge})
	if err != nil {
		// Unknown revocation state: the digest is not established as active.
		fmt.Fprintf(a.Err, "[skil] UNKNOWN: revocation state of %q cannot be established: %v\n", digest, err)
		return ExitGateFail
	}

	if revoked {
		fmt.Fprintf(a.Err, "[skil] REVOKED: Attestation digest %q was revoked! Reason: %s\n", digest, reason)
		return ExitGateFail
	}

	fmt.Fprintf(a.Out, "[skil] VALID: Attestation digest %q is active and not revoked.\n", digest)
	return ExitOK
}
