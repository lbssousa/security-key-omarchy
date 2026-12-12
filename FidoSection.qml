import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "SecurityKeyModel.js" as Model

// FIDO2/U2F for sudo and polkit: the keys registered for the user and, where
// sudo and polkit will read them, the button that registers the key plugged in;
// and whether they ask for the key's PIN along with the touch.
// SecurityKey.qml runs the commands, asking for the PIN first (PinDialog).
Section {
  id: fido

  property var strings: null
  property var credentials: []
  property var device: null
  // Where a key would go: the helper's "target" (fido_target in key-helper).
  property var target: ({ kind: "own", path: "" })
  property bool pinRequired: false
  readonly property bool needsPin: Model.needsPin(fido.pinRequired, fido.device)
  property int sharedCount: 0
  // The helper's "pinMode" ("" | "on" | "off" | "mixed") and "pinHelper".
  property string pinMode: ""
  property bool pinHelper: false
  property bool busy: false
  property bool running: false
  // The remove button waiting for confirmation (Model.credentialId), or "".
  property string pending: ""
  property string statusText: ""
  property string statusTone: "info"
  property color urgent: Commons.Color.urgent

  signal registerRequested()
  signal removeRequested(int index)
  signal cancelRequested()
  signal pinRequested(bool require)

  function t(key, fallback) { return fido.strings ? fido.strings.t(key, fallback) : (fallback || key) }

  function submit() {
    if (fido.busy || !fido.device || !Model.canRegister(fido.target) || fido.needsPin) return
    fido.registerRequested()
  }

  function notice() {
    var key = Model.targetNoticeKey(fido.target)
    if (key === "") return fido.needsPin ? fido.t("securityKey.fido.needsPin") : ""
    var text = fido.t(key)
    if (text.indexOf("%1") < 0) return text
    // No key asked for yet: %1 is Omarchy's FIDO2 setup, by the name the helper found.
    if (fido.target.kind === "no-pam") return text.arg(Model.ltr(Model.fido2Setup(fido.target)))
    return text.arg(Model.ltr(fido.target.path)).arg(Commons.I18n.formatNumber(Math.max(0, fido.sharedCount)))
  }

  // Back to the register button once the PIN dialog closes.
  function focusAction() {
    if (registerButton.visible) registerButton.forceActiveFocus()
  }

  // Alt+1-9 lands on the remove button of that key, so Enter confirms too.
  function focusRemove(index) {
    var row = credentialRows.itemAt(index)
    if (row) row.removeButton.forceActiveFocus()
  }

  glyph: "󰌆"
  title: t("securityKey.fido.title")
  subtitle: t("securityKey.fido.subtitle")

  Text {
    width: parent.width
    visible: fido.credentials.length === 0 && fido.sharedCount === 0
    textFormat: Text.PlainText
    text: fido.t("securityKey.fido.none")
    color: fido.foreground
    opacity: 0.7
    font.family: fido.fontFamily
    font.pixelSize: Style.font.bodySmall
  }

  Repeater {
    id: credentialRows
    model: fido.credentials

    Item {
      required property var modelData
      required property int index
      readonly property alias removeButton: removeButton
      width: parent ? parent.width : 0
      height: removeButton.implicitHeight

      Text {
        anchors.left: parent.left
        anchors.right: removeButton.left
        anchors.rightMargin: Style.spacing.lg
        anchors.verticalCenter: parent.verticalCenter
        textFormat: Text.PlainText
        text: "󰌋  " + (modelData.unused ? fido.t("securityKey.fido.credentialUnused", "Key %1 (not used by sudo or polkit)")
                                         : fido.t("securityKey.fido.credential", "Key %1")).arg(Model.ltr(modelData.label + "…"))
        horizontalAlignment: Text.AlignLeft
        color: fido.foreground
        font.family: fido.fontFamily
        font.pixelSize: Style.font.body
        elide: Text.ElideRight
      }

      Button {
        id: removeButton
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        focusable: true
        bordered: true
        enabled: !fido.busy
        iconText: "󰩺"
        text: index < 9 ? Model.shortcut(removeLabel, "Alt+" + (index + 1)) : removeLabel
        readonly property bool asking: fido.pending === Model.credentialId(modelData)
        readonly property string removeLabel: asking ? fido.t("securityKey.fido.confirmRemove") : fido.t("securityKey.fido.remove")
        selected: asking
        foreground: asking ? fido.urgent : fido.foreground
        accent: fido.accent
        fontFamily: fido.fontFamily
        onClicked: fido.removeRequested(index)
      }
    }
  }

  // On for PIN and touch; mixed (only one service asks) shows off, and
  // turning it on sets both.
  Toggle {
    id: pinToggle
    width: parent.width
    visible: Model.canSetPin(fido.pinMode, fido.pinHelper)
    enabled: !fido.busy
    opacity: enabled ? 1 : 0.5
    label: fido.t("securityKey.fido.pinToggle")
    description: fido.t(Model.pinModeKey(fido.pinMode))
    checked: fido.pinMode === "on"
    foreground: fido.foreground
    accent: fido.accent
    fontFamily: fido.fontFamily
    onClicked: fido.pinRequested(!checked)
  }

  Text {
    width: parent.width
    visible: Model.pinModeKey(fido.pinMode) !== "" && !fido.pinHelper
    textFormat: Text.PlainText
    text: fido.t("securityKey.fido.pinNoHelper")
    wrapMode: Text.Wrap
    horizontalAlignment: Text.AlignLeft
    color: fido.foreground
    opacity: 0.7
    font.family: fido.fontFamily
    font.pixelSize: Style.font.caption
  }

  Flow {
    width: parent.width
    spacing: Style.spacing.controlGap
    visible: !!fido.device && Model.canRegister(fido.target) && !fido.needsPin

    Button {
      id: registerButton
      visible: !fido.running
      focusable: true
      bordered: true
      enabled: !fido.busy
      iconText: "󰌆"
      text: Model.shortcut(Model.hasActive(fido.credentials) ? fido.t("securityKey.fido.registerAnother") : fido.t("securityKey.fido.register"), "Alt+R")
      foreground: fido.foreground
      accent: fido.accent
      fontFamily: fido.fontFamily
      onClicked: fido.submit()
    }

    Button {
      visible: fido.running
      focusable: true
      bordered: true
      text: Model.shortcut(fido.t("securityKey.cancel"), "Esc")
      foreground: fido.foreground
      accent: fido.accent
      fontFamily: fido.fontFamily
      onClicked: fido.cancelRequested()
    }
  }

  Text {
    width: parent.width
    visible: !!fido.device && fido.device.clientPin === true && fido.device.pinRetries >= 0 && fido.device.pinRetries < 8
    textFormat: Text.PlainText
    text: fido.t("securityKey.pinRetries", "%1 PIN tries left").arg(fido.device ? fido.device.pinRetries : 0)
    color: fido.urgent
    font.family: fido.fontFamily
    font.pixelSize: Style.font.caption
  }

  StatusLine {
    width: parent.width
    text: fido.statusText
    tone: fido.statusTone
    running: fido.running
    foreground: fido.foreground
    accent: fido.accent
    urgent: fido.urgent
  }

  Text {
    width: parent.width
    visible: text !== ""
    textFormat: Text.PlainText
    text: fido.notice()
    wrapMode: Text.Wrap
    horizontalAlignment: Text.AlignLeft
    color: fido.foreground
    opacity: 0.7
    font.family: fido.fontFamily
    font.pixelSize: Style.font.caption
  }
}
