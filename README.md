<img src="https://raw.githubusercontent.com/BirknerAlex/silo/main/assets/silo.svg" width="88" align="left" alt="Silo" />

# Silo

Self-hosted package registry for **RPM**, **Alpine APK**, **npm**,
**pacman** (Arch Linux), **Debian** (`apt`), and **Flatpak**. Publish over
gRPC; `dnf`, `apk`, `npm`, `pacman`, `apt` and `flatpak` consume the results
as real repositories over plain HTTP. Packages live in S3-compatible object
storage, everything else lives in Postgres. A repo/channel can also pull through one or more
upstream registries per format, optionally caching what it fetches, so it
doubles as a local mirror in front of the public registries.

<br clear="left"/>

## Why

GitLab's native RPM registry needs a paid tier. Pulp is heavier than this
needs. Nexus dropped real yum/rpm support from its open-source line. Silo
is a small alternative that keeps no local state, so replicas are
interchangeable and horizontal scaling is just `replicaCount`.

## Quickstart

```sh
docker compose up -d
docker compose logs silo | grep -A 12 'SILO BOOTSTRAP'
```

That brings up Silo, Postgres, and SeaweedFS. On the first start against an
empty database, Silo mints an admin token and an admin user and prints
them **once** — they're stored only as hashes.

```sh
silo login --server http://localhost:8080
silo publish ./my-package-1.0.0-1.x86_64.rpm --repo myrepo --channel stable
silo publish ./hello-1.0-r0.apk             --repo myrepo --channel edge
silo publish ./widget-1.0.0.tgz             --repo myrepo --channel stable
silo publish ./hello-1.0-1-x86_64.pkg.tar.zst --repo myrepo --channel arch
silo publish ./hello_1.0-1_amd64.deb        --repo myrepo --channel stable
silo publish ./hello.flatpak                --repo myrepo --channel apps
silo list --repo myrepo --channel stable
```

The format is inferred from the file extension; pass `--format` to be
explicit.

A Flatpak channel is an OSTree remote. Besides `.flatpak` bundles, `silo
publish-ostree` pushes the apps, runtimes and AppStream catalogue
(`appstream/<arch>`, `appstream2/<arch>`) of a local repository (what
`flatpak build-export` and `flatpak-builder --repo` produce, once
`flatpak build-update-repo` has generated the catalogue), uploading only the
objects the server lacks. A bundle carries no catalogue, so a remote fed only
by bundles has none, and `flatpak update` reports the missing
`appstream2/<arch>` ref for it:

```sh
silo publish-ostree ./repo --repo myrepo --channel apps
flatpak remote-add silo https://silo.example.com/myrepo/apps/silo.flatpakrepo
flatpak install silo org.example.Hello
```

## Admin console

The same listener serves a web console at `/admin` (for the quickstart,
<http://localhost:8080/admin/>). It does everything the CLI's admin commands
do — repos and their mode, packages, tokens, users, the audit log, retention
rules and pruning, pull-through upstreams, index rebuilds — and adds a
dashboard of usage and activity and a read-out of the server's configuration.

Sign in the way `silo login` does: with a password, through single sign-on
when the server has OIDC configured (the device flow, or an ID token you
already hold), or by pasting an API token such as the bootstrap one. What you
see follows your credential: an all-repos admin gets everything, a
repo-scoped admin the repos it reaches, anyone else a read-only browser.

It is a client of the authenticated API, not a second one, so it can do
nothing a token cannot. Set `admin_ui.enabled: false` to stop serving it.
The name `admin` is reserved: no new repo can be created with it.

## Publishing from CI

Any repository can publish to a silo instance with the reusable action in
this repo — it installs the matching `silo` CLI release and runs
`publish`, so callers don't hand-roll that themselves:

```yaml
- uses: BirknerAlex/silo/.github/actions/publish@main
  with:
    server: https://silo.example.com
    token: ${{ secrets.SILO_TOKEN }}
    repo: myrepo
    channel: stable
    files: dist/*.tgz
```

`files` accepts multiple globs, one per line. Pin to a tag (e.g. `@v0.10.0`)
instead of `@main` for a stable, reviewable dependency.

## Documentation

The [wiki](https://github.com/BirknerAlex/silo/wiki) has the full docs:

- [Introduction](https://github.com/BirknerAlex/silo/wiki/Introduction) — architecture, the format seam, distributed locking
- [Installation](https://github.com/BirknerAlex/silo/wiki/Installation) — installing the `silo` CLI itself: deb/rpm/apk/pacman, Homebrew, or the GitHub release
- [Setup](https://github.com/BirknerAlex/silo/wiki/Setup) — Docker Compose and Helm deployment, the `config.yaml` schema
- [Usage](https://github.com/BirknerAlex/silo/wiki/Usage) — tokens, repo public/private mode, administration
  - [RPM](https://github.com/BirknerAlex/silo/wiki/Usage-RPM), [APK](https://github.com/BirknerAlex/silo/wiki/Usage-APK), [npm](https://github.com/BirknerAlex/silo/wiki/Usage-npm), [pacman](https://github.com/BirknerAlex/silo/wiki/Usage-Pacman), [Deb](https://github.com/BirknerAlex/silo/wiki/Usage-Deb), [Flatpak](https://github.com/BirknerAlex/silo/wiki/Usage-Flatpak) — per-client config, with and without auth, signing
- [Maintenance](https://github.com/BirknerAlex/silo/wiki/Maintenance) — background jobs and retention-based package pruning
- [Contributing](https://github.com/BirknerAlex/silo/wiki/Contributing) — dev container, local builds, CI checks

## Contributing

Contributions are welcome from anyone — bug fixes, docs, and new package
formats alike. RPM, APK, npm, pacman, Deb, and Flatpak all hang off the same
`PackageFormat` seam, so adding another one is additive, not a rewrite.
See [Contributing](https://github.com/BirknerAlex/silo/wiki/Contributing)
for the dev container, local builds, and the checks CI runs.

## License

[MIT](LICENSE)
