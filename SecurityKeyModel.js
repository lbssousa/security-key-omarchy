// Pure helpers for the security key overlay, kept out of QML so node can
// test them (tests/js/).

// The first FIDO device the helper reported, or null.
function device(devices) {
  return devices && devices.length > 0 ? devices[0] : null
}

// The GPG section needs an OpenPGP card; the SSH one a key that keeps
// resident (discoverable) credentials.
function gpgVisible(card) {
  return !!card
}

function sshVisible(devices) {
  if (!devices) return false
  for (var i = 0; i < devices.length; i++) if (devices[i].rk) return true
  return false
}

// Registering is only offered where sudo and polkit will read the key: the
// helper's "target" is "own" or "shared" (see fido_target in key-helper).
function canRegister(target) {
  return !!target && (target.kind === "own" || target.kind === "shared")
}

var TARGET_NOTICES = {
  "no-pam": "securityKey.fido.pam.missing",
  "no-helper": "securityKey.fido.pam.noHelper",
  "other-file": "securityKey.fido.pam.otherFile",
  "mixed": "securityKey.fido.pam.mixed"
}

// Omarchy's FIDO2 setup, as the helper names it in a "no-pam" target:
// omarchy-security-fido2 after Omarchy 4.6.1, omarchy-setup-security-fido2 until then.
function fido2Setup(target) {
  return (target && target.setup) || "omarchy-setup-security-fido2"
}

// sudo or polkit only take a key with its PIN, and the one plugged in has none.
function needsPin(pinRequired, device) {
  return !!pinRequired && !!device && device.clientPin !== true
}

// What to say about the target instead of offering to register, or "".
function targetNoticeKey(target) {
  return (target && TARGET_NOTICES[target.kind]) || ""
}

var PIN_MODE_KEYS = {
  "on": "securityKey.fido.pinOn",
  "off": "securityKey.fido.pinOff",
  "mixed": "securityKey.fido.pinMixed"
}

// What the PIN toggle says about sudo's and polkit's pam_u2f lines (the
// helper's "pinMode"), or "" when neither uses pam_u2f.
function pinModeKey(mode) {
  return PIN_MODE_KEYS[mode] || ""
}

// The PIN toggle is offered when sudo or polkit use pam_u2f and the
// package's PAM helper is installed.
function canSetPin(mode, helper) {
  return pinModeKey(mode) !== "" && helper === true
}

// Whether a key is registered where sudo and polkit read it.
function hasActive(credentials) {
  for (var i = 0; credentials && i < credentials.length; i++) if (!credentials[i].unused) return true
  return false
}

// Latin runs with slashes, tildes or plus signs (paths, file names, Alt+R)
// inside right-to-left text: isolated, so the bidi algorithm doesn't move
// their punctuation around. Invisible in left-to-right text.
function ltr(text) {
  return "\u2066" + text + "\u2069"
}

// A button label with its key after it.
function shortcut(label, key) {
  return label + "  " + ltr(key)
}

// gpg's own grouping: ten blocks of four, an extra space in the middle.
function formatFingerprint(fpr) {
  var hex = String(fpr || "").toUpperCase()
  if (hex.length !== 40) return hex
  var blocks = hex.match(/.{4}/g)
  return blocks.slice(0, 5).join(" ") + "  " + blocks.slice(5).join(" ")
}

var ERROR_KEYS = {
  "pin-required": "securityKey.error.pinRequired",
  "pin-invalid": "securityKey.error.pinInvalid",
  "pin-blocked": "securityKey.error.pinBlocked",
  "timeout": "securityKey.error.timeout",
  "no-device": "securityKey.error.noDevice",
  "no-card": "securityKey.error.noDevice",
  "no-pin": "securityKey.fido.needsPin",
  "pin-unset": "securityKey.fido.pinUnset",
  "pam-failed": "securityKey.fido.pinFailed",
  "already-registered": "securityKey.fido.alreadyRegistered",
  "write-failed": "securityKey.error.writeFailed",
  // pkexec dismissed, refused or left unanswered (the shared authfile).
  "not-authorized": "securityKey.error.writeFailed",
  "import-failed": "securityKey.gpg.importFailed",
  "trust-failed": "securityKey.gpg.trustFailed",
  "secret-on-disk": "securityKey.gpg.secretOnDisk",
  "ssh-none": "securityKey.ssh.none",
  "ssh-exists": "securityKey.ssh.exists",
  "ssh-file-exists": "securityKey.ssh.fileExists",
  "ssh-not-on-key": "securityKey.ssh.notOnKey",
  "ssh-encrypted": "securityKey.ssh.encrypted",
  "ssh-damaged": "securityKey.ssh.damaged",
  "ssh-config-edited": "securityKey.ssh.hostLeftAlone",
  "ssh-config-foreign": "securityKey.ssh.hostLeftAlone",
  "ssh-config-link": "securityKey.ssh.hostLink",
  "ssh-config-conflict": "securityKey.ssh.hostConflict"
}

function errorKey(code) {
  return ERROR_KEYS[code] || "securityKey.error.generic"
}

// Alt+1-9 count the removable items of the tab shown: the registered keys
// on "fido", the SSH keys in ~/.ssh on "ssh". Item n (from 0) is
// { kind: "fido", index } or { kind: "ssh", index }, or null past the end.
function removable(tab, credentials, sshKeys, n) {
  if (n < 0) return null
  if (tab === "fido" && credentials && n < credentials.length) return { kind: "fido", index: n }
  if (tab === "ssh" && sshKeys && n < sshKeys.length) return { kind: "ssh", index: n }
  return null
}

// One tab per section the key can do, in the card's order: "fido" (also
// without the key, while keys are registered), "gpg", "ssh" (also while
// ~/.ssh holds resident keys).
function tabs(devices, credentials, card, sshKeys) {
  var out = []
  if (device(devices) !== null || (credentials && credentials.length > 0)) out.push("fido")
  if (gpgVisible(card)) out.push("gpg")
  if (sshVisible(devices) || (sshKeys && sshKeys.length > 0)) out.push("ssh")
  return out
}

// The tab picked, while it is still there; the first one otherwise.
function currentTab(tabs, chosen) {
  if (!tabs || tabs.length === 0) return ""
  return tabs.indexOf(chosen) >= 0 ? chosen : tabs[0]
}

// Ctrl+Tab and Ctrl+Shift+Tab: the next or previous tab (by 1 or -1),
// round the ends.
function nextTab(tabs, current, by) {
  if (!tabs || tabs.length === 0) return ""
  var at = Math.max(0, tabs.indexOf(current))
  return tabs[(at + by + tabs.length * 2) % tabs.length]
}

// What a remove button asks to confirm: "gpg:<fingerprint>"; credentialId()
// for FIDO2, sshKeyId() for SSH.
function removeId(kind, which) {
  return kind + ":" + which
}

// The fingerprint that identifies the OpenPGP card's key, or "".
function cardFingerprint(card) {
  return (card && card.fingerprints && card.fingerprints[0]) || ""
}

// The same for a registered FIDO2 key: the credential itself and the file it
// is in, never its row, which another key may take when the list changes.
function credentialId(credential) {
  return "fido:" + JSON.stringify([credential.store, credential.credential])
}

// Whether the list still has the registration with that credentialId().
function hasCredential(credentials, id) {
  for (var i = 0; credentials && i < credentials.length; i++) if (credentialId(credentials[i]) === id) return true
  return false
}

// The same for an SSH key in ~/.ssh: the file name and the helper's "id" of
// what it holds, since another key may take the name. <kind> is "ssh"
// (removing the copy) or "sshdel" (deleting the key from the security key).
function sshKeyId(kind, key) {
  return kind + ":" + JSON.stringify([key.name, key.id])
}

// Whether ~/.ssh still has the key with that sshKeyId(), of either kind.
function hasSshKeyId(sshKeys, id) {
  for (var i = 0; sshKeys && i < sshKeys.length; i++)
    if (sshKeyId("ssh", sshKeys[i]) === id || sshKeyId("sshdel", sshKeys[i]) === id) return true
  return false
}

// Which section an operation belongs to: "fido.register" -> "fido".
function section(op) {
  var dot = String(op || "").indexOf(".")
  return dot > 0 ? op.substring(0, dot) : ""
}

// Whether ~/.ssh still lists that file (sshKeys: the helper's entries).
function hasSshKey(sshKeys, name) {
  for (var i = 0; sshKeys && i < sshKeys.length; i++) if (sshKeys[i].name === name) return true
  return false
}

// A new resident SSH key, as key-helper checks it (create_problem): what
// follows "ssh:" in the application, and the user ID, are plain names (no
// slashes or ".."), so the copy gets the file name `ssh-keygen -K` gives it;
// the comment is printable ASCII. "" when the options are fine, else
// "application", "user" (also a name ending in .pub) or "comment".
var CREATE_APPLICATION = /^[A-Za-z0-9](?:[A-Za-z0-9._@:-]{0,126}[A-Za-z0-9])?$/
var CREATE_USER = /^[A-Za-z0-9](?:[A-Za-z0-9._@-]{0,62}[A-Za-z0-9])?$/
var SSH_ALGORITHMS = { "ed25519-sk": "ed25519_sk", "ecdsa-sk": "ecdsa_sk" }

function handleName(algorithm, application, user) {
  var suffix = [application, user].filter(function(part) { return part !== "" }).join("_")
  return "id_" + (SSH_ALGORITHMS[algorithm] || "ed25519_sk") + "_rk" + (suffix !== "" ? "_" + suffix : "")
}

function createProblem(options) {
  var application = String(options.application || "")
  var user = String(options.user || "")
  var comment = String(options.comment || "")
  if (application !== "" && (!CREATE_APPLICATION.test(application) || application.indexOf("..") >= 0)) return "application"
  if (user !== "" && (!CREATE_USER.test(user) || user.indexOf("..") >= 0)) return "user"
  if (/\.pub$/.test(handleName(options.algorithm, application, user))) return "user"
  if (comment.length > 128 || !/^[ -~]*$/.test(comment)) return "comment"
  return ""
}

var CREATE_PROBLEM_KEYS = {
  "application": "securityKey.ssh.invalidApplication",
  "user": "securityKey.ssh.invalidUser",
  "comment": "securityKey.ssh.invalidComment"
}

function createProblemKey(problem) {
  return CREATE_PROBLEM_KEYS[problem] || ""
}

var KEY_STATE_KEYS = {
  "missing": "securityKey.gpg.state.missing",
  "public": "securityKey.gpg.state.public",
  "ready": "securityKey.gpg.state.ready"
}

function keyStateKey(state) {
  return KEY_STATE_KEYS[state] || ""
}

if (typeof module !== "undefined") {
  module.exports = {
    device: device,
    gpgVisible: gpgVisible,
    sshVisible: sshVisible,
    canRegister: canRegister,
    needsPin: needsPin,
    targetNoticeKey: targetNoticeKey,
    fido2Setup: fido2Setup,
    pinModeKey: pinModeKey,
    canSetPin: canSetPin,
    hasActive: hasActive,
    formatFingerprint: formatFingerprint,
    errorKey: errorKey,
    section: section,
    keyStateKey: keyStateKey,
    ltr: ltr,
    removable: removable,
    tabs: tabs,
    currentTab: currentTab,
    nextTab: nextTab,
    removeId: removeId,
    cardFingerprint: cardFingerprint,
    credentialId: credentialId,
    hasCredential: hasCredential,
    sshKeyId: sshKeyId,
    hasSshKeyId: hasSshKeyId,
    shortcut: shortcut,
    hasSshKey: hasSshKey,
    handleName: handleName,
    createProblem: createProblem,
    createProblemKey: createProblemKey
  }
}
