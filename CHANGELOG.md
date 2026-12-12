# Changelog

## 0.8.8 (2026-12-12)

- Deleting a resident SSH key from the security key deletes the one confirmed,
  or nothing. The confirmation and the PIN dialog only had the file name, read
  again once the PIN was in, so another key that took the name in between
  could be deleted for good. Both now go by what the files hold, key handle
  included; the helper refuses when that changed, and the overlay shows the
  current keys. Found in the Omarchy plugin marketplace's review.
- The copy in `~/.ssh` is checked again once the key is deleted. One replaced
  meanwhile stays, with its line in the git host's file, and the overlay says
  so; it also says so when the copy couldn't be removed.
- Removing just the copy of an SSH key is bound to its contents in the same way.

## 0.8.7 (2026-12-12)

- Removing a key from `/etc/fido2/fido2` removes exactly the registration
  confirmed, all the way to the root helper. `omarchy-security-key-authfile
  remove-key` got only the key handle and dropped every entry of yours with
  it, even one changed while polkit was asking, or another one sharing the
  handle. It now takes the whole registration and looks for it again under its
  lock; if it isn't there exactly once, nothing is removed and the overlay
  shows the current lists. Found in the Omarchy plugin marketplace's review.
- It also keeps your other lines when that file has more than one for you. Only
  the first was read, and the rest were lost with the removal.

## 0.8.6 (2026-12-12)

- Removing a registered FIDO2 key removes the one confirmed, or nothing. The
  button sent a row number, counted again over the shared and personal lists
  as they were by then, so a list changed in between could lose another key.
  Confirming and removing now go by the credential itself and the file it is
  in. When that file no longer has it, the removal is refused and the overlay
  shows the current lists. Found in the Omarchy plugin marketplace's review.
- Removing the card's OpenPGP key from the keyring is bound to the fingerprint
  confirmed in the same way. With another card in by then, nothing is removed.

## 0.8.5 (2026-12-10)

- Ready for Omarchy's next release, which renames its FIDO2 setup from
  `omarchy-setup-security-fido2` to `omarchy-security-fido2` and drops the old
  name. `omarchy-security-key`'s terminal fallback and the overlay's "sudo and
  polkit don't ask for a security key yet" notice use whichever name is
  installed, so both work on Omarchy 4.6.1 and on the next release.
- The PIN switch no longer misses a `pam_u2f.so` entry split over several lines
  with a backslash. With the module on a later line, that file was skipped
  while the change was reported for both sudo and polkit. Such an entry is now
  refused before either file changes, the overlay reads the current setting
  from whole entries, and the helper names only the services it set.
- Rolling back an interrupted change keeps the originals when a file can't be
  compared (missing, unreadable). That counted as someone else's edit, and the
  journal was removed. The next run now stops until it can tell.

The last two were found in the Omarchy plugin marketplace's review.

## 0.8.4 (2026-12-04)

- The PIN switch works on a `pam_u2f.so` line that ends in a comment. Linux-PAM
  reads a line only up to its first `#`, and the options were added after it,
  so sudo and polkit ignored them while the overlay reported success. They now
  go before the comment, and the overlay reads the current setting from the
  same part of the line.
- Changing sudo and polkit is one transaction that survives an interruption.
  The originals and the new texts are kept in
  `/var/lib/omarchy-security-key-pam/journal` until both files are in. A file
  someone changed after it was read is never overwritten: the change stops and
  nothing is replaced. A change cut short (a kill, a reboot) is rolled back by
  the next run, which leaves alone any file changed since.

Both found in the Omarchy plugin marketplace's review.

## 0.8.3 (2026-12-04)

- Nothing an operation started outlives the helper. 0.8.2 had each program
  killed when the helper dies, but not the programs it starts in turn:
  making or downloading a resident SSH key left ssh-keygen's ssh-sk-helper
  (and its askpass) waiting for a touch after the overlay was gone. Each run
  now has a guard in a session of its own, holding a pipe only the helper
  writes to; when the helper dies, however it dies, the pipe closes and the
  guard kills the run's whole process group. A run that ends releases it.
- Changing whether sudo and polkit ask for the PIN no longer leaves one of
  them changed when the other can't be. `omarchy-security-key-pam` checks
  and writes out both files before replacing either; if replacing the second
  fails, the first is put back from a copy kept until both are in.

Both found in the Omarchy plugin marketplace's review.

## 0.8.2 (2026-12-02)

- No program the helper started outlives it. Quickshell SIGKILLs the helper
  when the overlay's component is destroyed, which skipped its cleanup and
  left a registration or download running in its own session. Each program
  now asks the kernel to kill it when the helper dies (PR_SET_PDEATHSIG).
  The root helper under pkexec is exempt (setuid clears it) and stays bounded
  by its own timeout. Found in the Omarchy plugin marketplace's review.

## 0.8.1 (2026-11-14)

- Every program the helper runs ends bounded. Each of its stdout and stderr
  is read up to 1 MiB; past that the program is stopped and the run fails,
  instead of growing the helper's memory. On a timeout, a cancel or the
  overlay closing, its process group gets SIGTERM, then SIGKILL after two
  seconds, and is reaped; a child left holding a pipe is killed too. Before,
  a timeout waited without bound for a program that ignored SIGTERM, and a
  cancelled run was signalled but never reaped. Found in the Omarchy plugin
  marketplace's review.

## 0.8.0 (2026-11-12)

- The FIDO2 tab chooses whether sudo and polkit ask for the key's PIN along
  with the touch, or for a touch alone. The switch runs `pkexec
  omarchy-security-key-pam pin-on` (or `pin-off`), a new helper in the Arch
  package with its own polkit action, which asks for an administrator. It
  only changes the `pam_u2f.so` auth lines of `/etc/pam.d/sudo` and
  `/etc/pam.d/polkit-1`, and in them only `pinverification=` (`1`, or
  dropped) and `userpresence=1`. When only one of them asks for the PIN, the
  switch shows off and says so; turning it on sets both. It refuses to ask
  for the PIN while the key plugged in has none. Without the package, the tab
  says to install it.

## 0.7.4 (2026-11-10)

- Restrict resident SSH key names strictly to safe characters. Resident key
  filenames created or imported from authenticators must match
  `^id_(?:ed25519_sk|ecdsa_sk)_rk(?:_[A-Za-z0-9._@:-]+)?$`. Before, malicious
  or hostile authenticators with carriage returns, newlines or spaces in their
  user IDs could produce filenames capable of injecting directives (such as
  `ProxyCommand`) into `IdentityFile` lines in `~/.ssh/config.d/<host>.conf`.
  Found in the Omarchy plugin marketplace's review.

## 0.7.3 (2026-11-08)

- No text input lives behind the PIN dialog. While it is open, the SSH tab's
  new-key form, the minutes editor and the public key of the key just made
  go, and come back when it closes, the form with what it held. Before, the
  form's three text fields stayed alive under the dialog while a new key was
  made, still reading every clipboard offer. Found in the Omarchy plugin
  marketplace's review.

## 0.7.2 (2026-11-07)

- The PIN dialog's field exists only while the PIN can be typed. Before, it
  was only hidden while the key waited for a touch, and a hidden text field
  still reads every clipboard offer. Found in the Omarchy plugin
  marketplace's review.

## 0.7.1 (2026-11-07)

- The SSH tab's new-key form and the minutes editor close when another tab is
  shown, when the SSH tab goes away (the key pulled out) and when the overlay
  closes. Their loaders are also inactive while the tab is hidden. Before,
  switching tabs or closing the overlay with the form open kept its three text
  fields alive and hidden, still reading every clipboard offer (0.6.1 had
  fixed the PIN dialog only). Found in the Omarchy plugin marketplace's
  review.

## 0.7.0 (2026-11-07)

- **Connection reuse** for the git hosts set up in `~/.ssh/config.d`, as in
  omarchy-yubikey. Setting a host up asks for the minutes, from 0 to 1440:
  *Use for <host>* opens them, and so does importing or creating a key whose
  host isn't set up yet. A configured host's *Reuse connections* button
  changes them. The default, 0, authenticates every new connection (and turns
  inherited multiplexing off). More than 0 keeps the authenticated connection
  that long (`ControlMaster auto`, `ControlPersist`, a socket in the private
  `~/.ssh/security-key/control`). The host's file keeps the setting when keys
  join or leave it. Files written by 0.6, without these lines, are still the
  overlay's and count as 0.
- The minutes field exists only while it is being edited, like the other text
  fields.

## 0.6.1 (2026-11-07)

- The PIN dialog and the new SSH key form create their text fields only while
  they are open, and the public key just made is shown only while there is
  one. A text input watches the clipboard for as long as it exists, shown or
  not, and Qt reads each new clipboard offer for it. Before, these fields
  lived with the shell for good, so another client's oversized or endless
  clipboard offer could exhaust memory or block the shell. Found in the
  Omarchy plugin marketplace's review.

## 0.6.0 (2026-11-07)

Brought over from omarchy-yubikey, with the fixes its review asked for:

- **New resident SSH keys**, from a form in the SSH tab (Alt+N): type,
  application, a random user ID by default, PIN and touch for every use, and
  a comment. The options are checked before the key is touched (no accented
  comments, no user ID that would name the copy like a `.pub` file), the copy
  gets the name `ssh-keygen -K` gives it, never over a file already there, and
  the overlay shows the public key with a copy button. A key with the same
  application and user ID on the security key is replaced only after the PIN
  dialog asks again.
- **Delete from security key**, next to each copy's *Remove copy*: two presses
  and the PIN, with a warning that it can't be undone. Only the credential of
  that copy is deleted, matched by its key handle, so a copy of a key replaced
  since deletes nothing; the host file is checked before anything is deleted.
- **Git hosts**: *Use for &lt;host&gt;* on keys whose application names a git
  host writes `~/.ssh/config.d/<host>.conf` (the host's keys, without the
  agent) and the `Include` for it. Hand-written or hand-edited files are left
  alone. Removing a copy takes it out of its host file.
- **OpenPGP**: once gpg uses the card, the import button reads *Update key*
  and fetches the public key again; until then it stands out.
- `sshKeys` in the helper's state are objects (`name`, `application`, `host`,
  `hostState`), and the state carries suggestions for a new key.

## 0.5.0 (2026-11-04)

- When sudo or polkit demand the PIN (`pinverification=1` on `pam_u2f`), a key
  without a PIN isn't registered, since it could never sign in: the overlay
  says to set one first. The FIDO2 tab no longer promises sign-in with just a
  touch.
- A key is only registered where sudo and polkit will read it. Without the
  package's helper for `/etc/fido2/fido2`, with PAM pinned to any other file,
  with sudo and polkit on different files, or with neither asking for a key,
  the overlay offers no register button and says why, instead of saving a key
  to `~/.config/Yubico/u2f_keys` that nothing reads.
- The overlay no longer lists keys from one file and saves them to another
  when PAM is pinned to a file other than `/etc/fido2/fido2`, the only one the
  helper writes.
- Registering the key plugged in a second time is refused without asking for a
  touch (`fido2-assert`, with `up=false`). Before, it added a second credential
  of the same key.
- Keys left in `~/.config/Yubico/u2f_keys` that sudo and polkit no longer read
  are listed as not used and can be removed.

## 0.4.0 (2026-11-03)

- The Arch package now installs `omarchy-security-key-authfile` and its polkit
  action (`org.omarchy.security-key.authfile`), so the overlay registers and
  removes keys in Omarchy's `/etc/fido2/fido2` without omarchy-multiuser. It
  takes the place of `omarchy-mu-fido2-authfile`, keeping its checks: only the
  caller's line, from `PKEXEC_UID`, with no `--user` and no `sudo` route.
- `omarchy-security-key` falls back to Omarchy's own terminal setup.

## 0.3.0 (2026-10-27)

- The three sections are tabs now (*FIDO2*, *OpenPGP*, *SSH*), one shown at
  a time, with the card keeping the height of the tallest. Ctrl+Tab and
  Ctrl+Shift+Tab (or Ctrl+Page Down/Up) switch tabs; an action's Alt key
  opens its tab, and a tab left while its action runs shows "…".
- Alt+1-9 count the items of the tab shown, so SSH keys start at Alt+1.
- The card no longer opens scrolled down when the key is reported before
  the overlay's window has its size.

## 0.2.0 (2026-10-27)

- When sudo and polkit read a shared authfile that
  [omarchy-multiuser](https://github.com/lbssousa/omarchy-multiuser)
  manages (`/etc/fido2/fido2`), the overlay lists the keys on your line
  there and registers and removes them through `pkexec
  omarchy-mu-fido2-authfile` (your own password, in the polkit agent),
  instead of only warning that PAM doesn't read your own list.

## 0.1.0 (2026-10-27)

- First release: the `lbssousa.security-key` overlay, after the security-key
  page of lbssousa/noctalia. Registers a FIDO2 key for sudo and polkit in the
  user's own `~/.config/Yubico/u2f_keys` (PIN asked in a dialog, touch,
  per-key removal) and says when PAM reads another authfile; imports the
  OpenPGP key on the card (card URL, then keyservers), links it to the card,
  trusts it and removes it from the keyring again (only card stubs, never a
  secret kept on disk); copies the key's resident SSH keys into `~/.ssh`
  without overwriting, and removes them one by one. The last two sections
  show only for keys that support them, and the overlay follows the key
  being plugged in or pulled out.
- Every action has an Alt key shown on its button; catalogs for every Omarchy
  language.
- `key-helper` (Python, standard library) drives fido2-token, pamu2fcfg, gpg
  and ssh-keygen; PINs never reach a command line, the environment or a log.
- `omarchy-security-key`, a PKGBUILD, and `just test` / `dev` / `link` /
  `validate` / `pkg`.
