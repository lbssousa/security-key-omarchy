const test = require("node:test")
const assert = require("node:assert/strict")
const Model = require("../../SecurityKeyModel.js")

const yubikey = { path: "/dev/hidraw1", name: "YubiKey", rk: true, clientPin: true }

test("the first device, if any", () => {
  assert.equal(Model.device([yubikey, { path: "/dev/hidraw2" }]), yubikey)
  assert.equal(Model.device([]), null)
  assert.equal(Model.device(null), null)
})

test("sections show only what the key supports", () => {
  assert.equal(Model.gpgVisible({ serial: "1" }), true)
  assert.equal(Model.gpgVisible(null), false)
  assert.equal(Model.sshVisible([yubikey]), true)
  assert.equal(Model.sshVisible([{ path: "/dev/hidraw2", rk: false }]), false)
  assert.equal(Model.sshVisible([]), false)
})

test("registering is offered only where sudo and polkit read the key", () => {
  for (const kind of ["own", "shared"]) {
    assert.equal(Model.canRegister({ kind }), true)
    assert.equal(Model.targetNoticeKey({ kind }), "")
  }
  for (const [kind, key] of [["no-pam", "missing"], ["no-helper", "noHelper"], ["other-file", "otherFile"], ["mixed", "mixed"]]) {
    assert.equal(Model.canRegister({ kind }), false)
    assert.equal(Model.targetNoticeKey({ kind }), "securityKey.fido.pam." + key)
  }
  assert.equal(Model.canRegister(null), false)
  assert.equal(Model.targetNoticeKey(null), "")
})

test("the FIDO2 setup a no-pam notice names", () => {
  assert.equal(Model.fido2Setup({ kind: "no-pam", path: "", setup: "omarchy-security-fido2" }), "omarchy-security-fido2")
  // A target the helper didn't send (the overlay's own default) keeps the 4.6 name.
  assert.equal(Model.fido2Setup({ kind: "no-pam", path: "" }), "omarchy-setup-security-fido2")
  assert.equal(Model.fido2Setup(null), "omarchy-setup-security-fido2")
})

test("a key without a PIN is turned away only where a PIN is demanded", () => {
  assert.equal(Model.needsPin(true, { clientPin: false }), true)
  assert.equal(Model.needsPin(true, { clientPin: true }), false)
  assert.equal(Model.needsPin(false, { clientPin: false }), false)
  assert.equal(Model.needsPin(true, null), false)
  assert.equal(Model.errorKey("no-pin"), "securityKey.fido.needsPin")
})

test("only keys sudo and polkit read count as registered", () => {
  assert.equal(Model.hasActive([{ unused: true }, { unused: false }]), true)
  assert.equal(Model.hasActive([{ unused: true }]), false)
  assert.equal(Model.hasActive([]), false)
  assert.equal(Model.hasActive(null), false)
  assert.equal(Model.errorKey("already-registered"), "securityKey.fido.alreadyRegistered")
})

test("fingerprints group like gpg prints them", () => {
  assert.equal(Model.formatFingerprint("bac0b1b569777a733e37447fb10712c404063d38"),
    "BAC0 B1B5 6977 7A73 3E37  447F B107 12C4 0406 3D38")
  assert.equal(Model.formatFingerprint("ABC"), "ABC")
})

test("error codes and operations", () => {
  assert.equal(Model.errorKey("pin-invalid"), "securityKey.error.pinInvalid")
  assert.equal(Model.errorKey("weird"), "securityKey.error.generic")
  assert.equal(Model.section("fido.register"), "fido")
  assert.equal(Model.section("refresh"), "")
  assert.equal(Model.keyStateKey("ready"), "securityKey.gpg.state.ready")
  assert.equal(Model.keyStateKey("none"), "")
})

test("latin runs isolated for right-to-left text", () => {
  assert.equal(Model.ltr("~/.ssh"), "⁦~/.ssh⁩")
  assert.equal(Model.shortcut("Remove", "Alt+1"), "Remove  ⁦Alt+1⁩")
  assert.deepEqual(["id_ed25519_sk_rk"].map(Model.ltr), ["⁦id_ed25519_sk_rk⁩"])
})

test("Alt+N counts the removable items of the tab shown", () => {
  const creds = [{ label: "a" }, { label: "b" }]
  const ssh = [{ name: "id_ed25519_sk_rk" }, { name: "id_ed25519_sk_rk_github.com" }]
  assert.deepEqual(Model.removable("fido", creds, ssh, 1), { kind: "fido", index: 1 })
  assert.equal(Model.removable("fido", creds, ssh, 2), null)
  assert.deepEqual(Model.removable("ssh", creds, ssh, 1), { kind: "ssh", index: 1 })
  assert.equal(Model.removable("ssh", creds, ssh, 2), null)
  assert.equal(Model.removable("gpg", creds, ssh, 0), null)
  assert.equal(Model.removable("fido", creds, ssh, -1), null)
  assert.equal(Model.removeId("gpg", Model.cardFingerprint({ fingerprints: ["AAAA", "BBBB"] })), "gpg:AAAA")
  assert.equal(Model.cardFingerprint({ fingerprints: [] }), "")
  assert.equal(Model.cardFingerprint(null), "")
  assert.equal(Model.errorKey("secret-on-disk"), "securityKey.gpg.secretOnDisk")
  assert.equal(Model.errorKey("not-authorized"), "securityKey.error.writeFailed")
})

test("a FIDO2 removal is confirmed for the registration, not its row", () => {
  const a = { store: "/etc/fido2/fido2", credential: "A,p,es256,+presence" }
  const b = { store: "/etc/fido2/fido2", credential: "B,p,es256,+presence" }
  const pending = Model.credentialId(a)
  assert.ok(Model.hasCredential([b, a], pending))
  assert.ok(!Model.hasCredential([b], pending))
  assert.notEqual(Model.credentialId(b), pending)
  // The same credential in the other list is another registration.
  assert.ok(!Model.hasCredential([{ store: "/home/ada/.config/Yubico/u2f_keys", credential: a.credential }], pending))
  assert.ok(!Model.hasCredential(null, pending))
})

test("an SSH removal is confirmed for the key, not its file name", () => {
  const key = { name: "id_ed25519_sk_rk", id: "one" }
  const replaced = { name: "id_ed25519_sk_rk", id: "two" }
  for (const kind of ["ssh", "sshdel"]) {
    const pending = Model.sshKeyId(kind, key)
    assert.ok(Model.hasSshKeyId([{ name: "id_ed25519_sk_rk_x", id: "x" }, key], pending))
    assert.ok(!Model.hasSshKeyId([replaced], pending))
    assert.ok(!Model.hasSshKeyId(null, pending))
  }
  assert.notEqual(Model.sshKeyId("ssh", key), Model.sshKeyId("sshdel", key))
})

test("one tab per section the key can do", () => {
  const card = { serial: "1" }
  assert.deepEqual(Model.tabs([yubikey], [], card, []), ["fido", "gpg", "ssh"])
  assert.deepEqual(Model.tabs([{ path: "/dev/hidraw2", rk: false }], [], null, []), ["fido"])
  assert.deepEqual(Model.tabs([], [{ label: "a" }], null, [{ name: "id_ed25519_sk_rk" }]), ["fido", "ssh"])
  assert.deepEqual(Model.tabs([], [], card, []), ["gpg"])
  assert.deepEqual(Model.tabs([], [], null, []), [])
})

test("the tab shown, and Ctrl+Tab round the tabs", () => {
  const all = ["fido", "gpg", "ssh"]
  assert.equal(Model.currentTab(all, "ssh"), "ssh")
  assert.equal(Model.currentTab(["fido", "gpg"], "ssh"), "fido")
  assert.equal(Model.currentTab(all, ""), "fido")
  assert.equal(Model.currentTab([], "fido"), "")
  assert.equal(Model.nextTab(all, "gpg", 1), "ssh")
  assert.equal(Model.nextTab(all, "ssh", 1), "fido")
  assert.equal(Model.nextTab(all, "fido", -1), "ssh")
  assert.equal(Model.nextTab(["gpg"], "gpg", 1), "gpg")
  assert.equal(Model.nextTab([], "fido", 1), "")
})

test("new SSH keys: the copy's file name and what the helper would refuse", () => {
  const options = { algorithm: "ed25519-sk", application: "github.com", user: "0123456789abcdef", comment: "ada@host" }
  assert.equal(Model.handleName("ed25519-sk", "github.com", "work"), "id_ed25519_sk_rk_github.com_work")
  assert.equal(Model.handleName("ecdsa-sk", "", ""), "id_ecdsa_sk_rk")
  assert.equal(Model.createProblem(options), "")
  assert.equal(Model.createProblem({ ...options, application: "", user: "" }), "")
  assert.equal(Model.createProblem({ ...options, application: "a/b" }), "application")
  assert.equal(Model.createProblem({ ...options, application: "a..b" }), "application")
  assert.equal(Model.createProblem({ ...options, user: "work.pub" }), "user")
  assert.equal(Model.createProblem({ ...options, application: "x.pub", user: "" }), "user")
  assert.equal(Model.createProblem({ ...options, comment: "café" }), "comment")
  assert.equal(Model.createProblem({ ...options, comment: "a".repeat(129) }), "comment")
  assert.equal(Model.createProblemKey("user"), "securityKey.ssh.invalidUser")
  assert.equal(Model.createProblemKey(""), "")
})

test("SSH keys by name, and the new error codes", () => {
  const ssh = [{ name: "id_ed25519_sk_rk" }]
  assert.equal(Model.hasSshKey(ssh, "id_ed25519_sk_rk"), true)
  assert.equal(Model.hasSshKey(ssh, "id_x"), false)
  assert.equal(Model.errorKey("ssh-not-on-key"), "securityKey.ssh.notOnKey")
  assert.equal(Model.errorKey("ssh-config-foreign"), "securityKey.ssh.hostLeftAlone")
})

test("the PIN toggle follows sudo's and polkit's pam_u2f lines", () => {
  assert.equal(Model.pinModeKey("on"), "securityKey.fido.pinOn")
  assert.equal(Model.pinModeKey("off"), "securityKey.fido.pinOff")
  assert.equal(Model.pinModeKey("mixed"), "securityKey.fido.pinMixed")
  assert.equal(Model.pinModeKey(""), "")
  assert.equal(Model.pinModeKey(undefined), "")
  assert.equal(Model.canSetPin("off", true), true)
  assert.equal(Model.canSetPin("mixed", true), true)
  assert.equal(Model.canSetPin("on", false), false)
  assert.equal(Model.canSetPin("", true), false)
  assert.equal(Model.errorKey("pin-unset"), "securityKey.fido.pinUnset")
  assert.equal(Model.errorKey("pam-failed"), "securityKey.fido.pinFailed")
})
