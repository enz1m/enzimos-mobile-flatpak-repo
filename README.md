# enzimOS Mobile Flatpak releases

Add the remote with:

```sh
flatpak remote-add --user enzim-mobile https://mobile-flatpak.enzim.dev/enzim-mobile.flatpakrepo
flatpak remote-ls --user enzimos-mobile
```

The mobile repository uses collection ID `dev.enzim.MobileApps`, app branch
`alpha` and the mobile Flatpak signing key. It starts with an empty app catalog.
The receiver uses `/srv/enzimos-mobile-flatpak` and loopback port 8191.

Build the app into an unsigned archive repository with
`flatpak-builder --repo=unsigned --default-branch=alpha BUILD_DIR MANIFEST`
on the target architecture. Add its ID to `deploy/approved-apps.json`
and a listing to `apps/apps.json`. Install the updated approval file on
the receiver before publishing. Use `./enzflat release --help` to sign an
incremental release against the active bundle, specifying the trusted mobile
GnuPG home, app ID, signed base bundle and `--arch aarch64`.
The active bundle and signature are available at
`https://mobile-flatpak-upload.enzim.dev/api/v1/current/bundle.tar.gz`
and the same URL with `.asc` appended.
Publish a GitHub Release with `repository.tar.gz` and `repository.tar.gz.asc`.

The **Deploy signed Flatpak release** workflow checks the pinned public key in
`deploy/release-key.gpg`, uploads to the mobile receiver and mirrors to its R2
bucket. The signer stays off the receiver and Actions. Use
`python3 delivery.py status --config deploy/delivery.json` with delivery credentials
to check the active mirror. R2 retains the newest three releases and releases
published within 14 days. Use `serve` with a retained digest for a temporary
edge rollback or publish a freshly signed release to roll back the receiver
and edge together.

## Community

Questions, ideas or something to show? Join the [enzimOS forum](https://forum.enzim.dev).
