/*
    SPDX-FileCopyrightText: 2016 David Edmundson <davidedmundson@kde.org>

    SPDX-License-Identifier: LGPL-2.0-or-later
*/

// Plasma's MainBlock.qml and NoPasswordUnlock.qml in the BloodLoss look.

import QtQuick
import QtQuick.Layouts
import QtQuick.Templates as T

import org.kde.kscreenlocker as ScreenLocker

FocusScope {
    id: form

    property bool lockScreenUiVisible: false
    property bool passwordInputVisible: true
    // Set when an authenticator without a prompt has let the user in.
    property bool noPassword: false
    property bool showPassword: false
    property string userName

    // What is said under the field.
    property bool errorShown: false
    property string message
    property bool capsLock: false
    property string slowKeys
    property bool checking: false

    readonly property alias mainPasswordBox: passwordBox
    default property alias extras: extraColumn.data

    signal passwordResult(string password)
    signal typed()

    implicitHeight: column.implicitHeight

    function startLogin() {
        const password = passwordBox.text
        // Move the focus off the text field before the greeter may quit,
        // see https://bugreports.qt.io/browse/QTBUG-55460
        if (unlockButton.visible) {
            unlockButton.forceActiveFocus();
        }
        form.showPassword = false;
        passwordResult(password);
    }

    function reject() {
        if (animated) {
            shake.restart();
        }
    }

    function focusPassword() {
        if (passwordBox.visible) {
            passwordBox.forceActiveFocus();
        } else {
            unlockButton.forceActiveFocus();
        }
    }

    property bool animated: true
    transform: Translate { id: shift }
    SequentialAnimation {
        id: shake
        NumberAnimation { target: shift; property: "x"; to: -12; duration: 40 }
        NumberAnimation { target: shift; property: "x"; to: 12; duration: 60 }
        NumberAnimation { target: shift; property: "x"; to: -6; duration: 60 }
        NumberAnimation { target: shift; property: "x"; to: 0; duration: 40 }
    }

    component FailableLabel : Text {
        id: failable
        required property int kind
        required property string label

        visible: authenticator.authenticatorTypes & kind
        text: label
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        Layout.fillWidth: true
        Layout.topMargin: 12
        font.family: "Inter"
        font.pixelSize: 14
        color: "#99938E"

        Connections {
            target: authenticator
            function onNoninteractiveError(kind, authenticator) {
                if (kind & failable.kind) {
                    failable.text = Qt.binding(() => authenticator.errorMessage)
                    failable.color = "#FF4A60"
                    labelTimer.restart()
                }
            }
        }
        Timer {
            id: labelTimer
            interval: 5000
            onTriggered: {
                failable.text = Qt.binding(() => failable.label)
                failable.color = "#99938E"
            }
        }
    }

    component Message : RowLayout {
        id: line
        property alias text: words.text
        property color tone: "#C9C4BF"
        property bool drop: false
        visible: text !== ""
        Layout.fillWidth: true
        spacing: 8
        Image {
            visible: line.drop
            source: Qt.resolvedUrl("art/drop.svg")
            Layout.preferredWidth: 14
            Layout.preferredHeight: 14
            Layout.alignment: Qt.AlignTop
            Layout.topMargin: 2
            sourceSize: Qt.size(28, 28)
        }
        Text {
            id: words
            Layout.fillWidth: true
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            font.family: "Inter"
            font.pixelSize: 14
            color: line.tone
        }
    }

    ColumnLayout {
        id: column
        width: parent.width
        spacing: 0

        Text {
            Layout.fillWidth: true
            text: form.userName
            textFormat: Text.PlainText
            elide: Text.ElideRight
            font.family: serif.name
            font.pixelSize: 30
            color: "#F1EEEA"
            FontLoader { id: serif; source: Qt.resolvedUrl("../fonts/BloodLossSerif.ttf") }
        }

        Text {
            visible: passwordBox.visible
            Layout.topMargin: 22
            Layout.bottomMargin: 5
            text: i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:placeholder in text field", "Password")
            textFormat: Text.PlainText
            font.family: "JetBrains Mono"
            font.pixelSize: 12
            font.bold: true
            color: "#C9C4BF"
        }

        T.TextField {
            id: passwordBox
            visible: form.passwordInputVisible && !form.noPassword
            focus: true
            Layout.fillWidth: true
            Layout.preferredHeight: 52
            leftPadding: 17
            rightPadding: 48
            verticalAlignment: TextInput.AlignVCenter

            font.family: "JetBrains Mono"
            font.pixelSize: 16
            color: "#F1EEEA"
            selectionColor: "#F1EEEA"
            selectedTextColor: "#0A0909"
            clip: true
            echoMode: form.showPassword ? TextInput.Normal : TextInput.Password
            passwordCharacter: "\u25CF"
            passwordMaskDelay: 0
            inputMethodHints: Qt.ImhHiddenText | Qt.ImhSensitiveData | Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
            // Implicitly active based on focus rather than visibility; keep
            // the cursor still while the screen is idle.
            cursorVisible: visible && form.lockScreenUiVisible
            cursorDelegate: Rectangle {
                width: 2
                color: "#F1EEEA"
                visible: passwordBox.cursorVisible
            }
            Accessible.name: i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:placeholder in text field", "Password")
            Accessible.passwordEdit: true

            text: PasswordSync.password

            background: Rectangle {
                color: "#0A0909"
                border.width: form.errorShown || passwordBox.activeFocus ? 2 : 1
                border.color: form.errorShown ? "#FF4A60" : passwordBox.activeFocus ? "#F1EEEA" : "#3B3533"
            }

            // A text field keeps the keys it takes to itself: say that
            // somebody is there.
            onTextEdited: form.typed()

            onAccepted: {
                if (form.lockScreenUiVisible) {
                    form.startLogin();
                }
            }

            T.AbstractButton {
                id: reveal
                anchors.right: parent.right
                anchors.rightMargin: 8
                anchors.verticalCenter: parent.verticalCenter
                width: 34
                height: 34
                visible: passwordBox.text !== ""
                focusPolicy: Qt.NoFocus
                Accessible.name: i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button accessible only", "Show password")
                onClicked: form.showPassword = !form.showPassword
                contentItem: Item {
                    Image {
                        anchors.centerIn: parent
                        source: Qt.resolvedUrl("art/reveal.svg")
                        width: 18
                        height: 18
                        sourceSize: Qt.size(36, 36)
                        opacity: form.showPassword || reveal.hovered ? 1 : 0.6
                    }
                }
            }
        }

        Binding {
            target: PasswordSync
            property: "password"
            value: passwordBox.text
        }

        Message {
            Layout.topMargin: 12
            drop: true
            tone: "#FF4A60"
            text: form.errorShown ? form.message : ""
        }
        Message {
            Layout.topMargin: 12
            text: form.errorShown ? "" : form.message !== "" ? form.message : form.checking ? "checking\u2026" : ""
        }
        Message {
            Layout.topMargin: 8
            tone: "#D9B26A"
            text: form.capsLock ? i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:status", "Caps Lock is on") : ""
        }
        Message {
            Layout.topMargin: 8
            tone: "#D9B26A"
            text: form.slowKeys
        }

        BloodButton {
            id: unlockButton
            visible: passwordBox.visible || form.noPassword
            Layout.topMargin: 22
            Layout.preferredHeight: 48
            Layout.preferredWidth: Math.max(148, implicitWidth)
            kind: "main"
            font.bold: true
            font.letterSpacing: 1.5
            text: i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button accessible only", "Unlock").toLocaleUpperCase(Qt.locale())
            onClicked: form.noPassword ? Qt.quit() : form.startLogin()
        }

        FailableLabel {
            kind: ScreenLocker.Authenticator.Fingerprint
            label: i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:usagetip", "(or scan your fingerprint on the reader)")
        }
        FailableLabel {
            kind: ScreenLocker.Authenticator.Smartcard
            label: i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:usagetip", "(or scan your smartcard)")
        }

        ColumnLayout {
            id: extraColumn
            Layout.fillWidth: true
            Layout.topMargin: 16
            spacing: 12
        }
    }

    Component.onCompleted: focusPassword()
    onNoPasswordChanged: focusPassword()
}
