/*
    SPDX-FileCopyrightText: 2014 Aleix Pol Gonzalez <aleixpol@blue-systems.com>
    SPDX-FileCopyrightText: 2026 Kristen McWilliam <kristen@kde.org>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

// Plasma's LockScreenUi.qml in the BLOODLOSS look. What it does with the
// authenticator, the focus and the timers is Plasma's; only the look differs.

import QtQml
import QtQuick
import QtQuick.Layouts
import QtQuick.Window

import org.kde.plasma.clock as PlasmaClock
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.private.accessibility
import org.kde.plasma.workspace.components as PW
import org.kde.plasma.workspace.keyboardlayout as Keyboards
import org.kde.plasma.private.keyboardindicator as KeyboardIndicator
import org.kde.kirigami as Kirigami
import org.kde.kscreenlocker as ScreenLocker
import org.kde.ki18n

import org.kde.plasma.private.sessions
import org.kde.breeze.components

Item {
    id: lockScreenUi

    // Whether we expect a given authenticator to prompt for a credential at all.
    property bool expectingPrompt: false // this is set for real when an authenticator is selected
    property bool showPrompt: false // this is set for real when an authenticator is selected
    property bool errorShown: false

    readonly property bool wide: width > 1600
    readonly property real side: wide ? 96 : width > 1100 ? 64 : 40
    // The picture and the big clock follow the screen, the rest keeps its size.
    readonly property real design: Math.min(width / 1920, height / 1080)

    function handleMessage(msg) {
        if (!msg) {
            return;
        }
        if (!root.notification) {
            root.notification += msg;
        } else if (root.notification.includes(msg)) {
            root.notificationRepeated();
        } else {
            root.notification += "\n" + msg
        }
        lockScreenRoot.uiVisible = true
    }

    property string pendingPassword

    Kirigami.Theme.inherit: false
    Kirigami.Theme.colorSet: Kirigami.Theme.Complementary

    Connections {
        target: authenticator
        function onFailed(kind) {
            if (kind != 0) { // if this is coming from the noninteractive authenticators
                return;
            }
            const msg = i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:status", "Unlocking failed");
            mainBlock.checking = false;
            lockScreenUi.errorShown = true;
            lockScreenUi.handleMessage(msg);
            root.clearPassword();
            authenticator.startAuthenticating();
            notificationRemoveTimer.restart();
            mainBlock.reject();
        }

        function onSucceeded() {
            // This is important. It stops the all pending authentication processes, preventing timeouts etc.
            authenticator.stopAuthenticating()

            if (!lockScreenUi.expectingPrompt) {
                Qt.quit()
            }
            if (authenticator.hadPrompt) {
                Qt.quit();
            } else {
                mainBlock.noPassword = true;
                lockScreenRoot.uiVisible = true;
            }
        }

        function onInfoMessageChanged() {
            lockScreenUi.handleMessage(authenticator.infoMessage);
        }

        function onErrorMessageChanged() {
            if (authenticator.errorMessage) {
                mainBlock.checking = false;
                lockScreenUi.errorShown = true;
            }
            lockScreenUi.handleMessage(authenticator.errorMessage);
        }

        function onPromptChanged() {
            if (authenticator.prompt) {
                mainBlock.checking = false;
            }
            lockScreenUi.handleMessage(authenticator.prompt);
        }
        function onPromptForSecretChanged() {
            if (authenticator.promptForSecret) {
                mainBlock.checking = false;
            }
            mainBlock.showPassword = false;
            mainBlock.mainPasswordBox.forceActiveFocus();
            if (lockScreenUi.showPrompt) {
                lockScreenUi.handleMessage(authenticator.promptForSecret);
            }
        }
    }

    SessionManagement {
        id: sessionManagement
    }

    AccessibilityStatus {
        id: accessibilityStatus
    }

    KeyboardIndicator.KeyState {
        id: capsLockState
        key: Qt.Key_CapsLock
    }

    Connections {
        target: sessionManagement
        function onAboutToSuspend() {
            root.clearPassword();
        }
    }

    Connections {
        target: root
        function onClearPassword() {
            mainBlock.mainPasswordBox.forceActiveFocus();
            mainBlock.mainPasswordBox.text = "";
            mainBlock.mainPasswordBox.text = Qt.binding(() => PasswordSync.password);
        }
        function onNotificationRepeated() {
            mainBlock.reject();
        }
        function onNotificationChanged() {
            if (!root.notification) {
                lockScreenUi.errorShown = false;
            }
        }
    }

    PlasmaClock.Clock {
        id: timeSource
        trackSeconds: false
    }

    // The black ground covers the wallpaper.
    Rectangle {
        anchors.fill: parent
        color: "#0A0909"
    }

    // The eye: whole screen pixels only, against the right edge where its
    // thread leaves.
    Image {
        id: eye
        readonly property real ratio: Screen.devicePixelRatio > 0 ? Screen.devicePixelRatio : 1
        readonly property int whole: Math.max(1, Math.floor(Math.min(lockScreenUi.width * ratio / 960, lockScreenUi.height * ratio / 540)))
        source: Qt.resolvedUrl("art/eye.png")
        width: 960 * whole / ratio
        height: 540 * whole / ratio
        x: Math.round((lockScreenUi.width - width) * ratio) / ratio
        y: Math.round((lockScreenUi.height - height) / 2 * ratio) / ratio
        smooth: false
    }

    FontLoader { id: clockFont; source: Qt.resolvedUrl("../fonts/BloodLossClock.ttf") }
    FontLoader { source: Qt.resolvedUrl("../fonts/JetBrainsMono.ttf") }
    FontLoader { source: Qt.resolvedUrl("../fonts/Inter-Regular.ttf") }

    MouseArea {
        id: lockScreenRoot

        property bool uiVisible: false
        property bool seenPositionChange: false
        property bool blockUI: containsMouse && (mainBlock.noPassword || mainBlock.mainPasswordBox.text.length > 0 || Keyboards.KWinVirtualKeyboard.visible)

        anchors.fill: parent
        hoverEnabled: true
        cursorShape: uiVisible ? Qt.ArrowCursor : Qt.BlankCursor
        drag.filterChildren: true
        onPressed: uiVisible = true;
        onPositionChanged: {
            uiVisible = seenPositionChange;
            seenPositionChange = true;
        }
        onUiVisibleChanged: {
            if (uiVisible) {
                Window.window.requestActivate();
            } else {
                mainBlock.checking = false;
            }

            if (blockUI) {
                fadeoutTimer.running = false;
            } else if (uiVisible) {
                fadeoutTimer.restart();
            }
            if (uiVisible) {
                authenticator.startAuthenticating();
            } else {
                authenticator.stopAuthenticating();
            }
        }

        Timer { // heart beat keeping the backend active for as long as we are in visible state
            interval: 1000
            running: !authenticator.unlocked && parent.uiVisible
            repeat: true
            onTriggered: authenticator.startAuthenticating()
        }

        onBlockUIChanged: {
            if (blockUI) {
                fadeoutTimer.running = false;
                uiVisible = true;
            } else {
                fadeoutTimer.restart();
            }
        }
        ScreenLocker.ActiveScreenMonitor {
            id: activeScreenMonitor
            lockscreenState: ScreenLocker.LockscreenState
            window: lockScreenRoot.Window.window
            onActiveChanged: {
                if(!active) {
                    lockScreenRoot.uiVisible = false;
                }
            }
        }
        Keys.onEscapePressed: {
            // If the escape key is pressed, kscreenlocker will turn off the screen.
            // We do not want to show the password prompt in this case.
            if (uiVisible) {
                uiVisible = false;
                if (Keyboards.KWinVirtualKeyboard.visible) {
                    Keyboards.KWinVirtualKeyboard.active = false;
                }
                root.clearPassword();
            }
        }
        Keys.onPressed: event => {
            uiVisible = true;
            event.accepted = false;
        }
        Timer {
            id: fadeoutTimer
            interval: 10000
            onTriggered: {
                if (!lockScreenRoot.blockUI) {
                    mainBlock.showPassword = false;
                    lockScreenRoot.uiVisible = false;
                }
            }
        }
        Timer {
            id: notificationRemoveTimer
            interval: 3000
            onTriggered: root.notification = ""
        }

        PropertyAnimation {
            id: launchAnimation
            target: lockScreenUi
            property: "opacity"
            from: 0
            to: 1
            duration: Kirigami.Units.veryLongDuration * 2
        }

        Component.onCompleted: launchAnimation.start();

        // The big clock and the date.
        Item {
            id: clock
            x: lockScreenUi.side
            y: Math.round(Math.max(32, 88 * lockScreenUi.design))
            width: digits.implicitWidth
            height: dateLine.y + dateLine.height
            visible: config.alwaysShowClock && (lockScreenRoot.uiVisible || !config.hideClockWhenIdle)

            TextMetrics {
                id: digitBox
                font: digits.font
                text: "0"
            }
            FontMetrics {
                id: digitFont
                font: digits.font
            }
            Text {
                id: digits
                // The top of the digits sits at the top of the item.
                y: -(digitFont.ascent + digitBox.tightBoundingRect.y)
                text: Qt.formatTime(timeSource.dateTime, "HH:mm")
                textFormat: Text.PlainText
                // Rasterised at its size: distance fields round the corners
                // of letters this large.
                renderType: Text.NativeRendering
                font.family: clockFont.name
                font.pixelSize: Math.max(120, Math.round(364 * lockScreenUi.design))
                color: "#F1EEEA"
            }
            Text {
                id: dateLine
                x: 4
                y: digitBox.tightBoundingRect.height + Math.round(Math.max(14, 30 * lockScreenUi.design))
                text: Qt.locale().toString(timeSource.dateTime, "dddd d MMMM").toLocaleLowerCase(Qt.locale())
                textFormat: Text.PlainText
                font.family: "JetBrains Mono"
                font.pixelSize: lockScreenUi.wide ? 20 : 15
                color: "#C9C4BF"
            }
        }

        Text {
            x: lockScreenUi.side
            y: Math.round(lockScreenUi.height * 0.748)
            visible: !lockScreenRoot.uiVisible
            text: "press any key"
            textFormat: Text.PlainText
            font.family: "JetBrains Mono"
            font.pixelSize: lockScreenUi.wide ? 20 : 15
            color: "#C9C4BF"
        }

        PasswordForm {
            id: mainBlock
            animated: Kirigami.Units.longDuration > 1
            x: lockScreenUi.side
            y: {
                const under = clock.y + clock.height + Math.max(24, 110 * lockScreenUi.design);
                // Stay on the screen, and above the on-screen keyboard.
                const room = lockScreenUi.height - 84 - implicitHeight;
                if (Keyboards.KWinVirtualKeyboard.visible) {
                    return Math.max(8, Keyboards.KWinVirtualKeyboard.height > 0 ? lockScreenUi.height - Keyboards.KWinVirtualKeyboard.height - 260 : 8);
                }
                return Math.round(Math.max(8, Math.min(under, room)));
            }
            width: lockScreenUi.wide ? 420 : lockScreenUi.width > 1100 ? 400 : 360
            focus: true
            // Invisible items keep the keyboard focus, so the first key
            // pressed on the idle screen is already part of the password.
            opacity: lockScreenRoot.uiVisible ? 1 : 0
            visible: opacity > 0
            Behavior on opacity {
                NumberAnimation { duration: Kirigami.Units.longDuration }
            }

            lockScreenUiVisible: lockScreenRoot.uiVisible
            userName: kscreenlocker_userName
            errorShown: lockScreenUi.errorShown && root.notification !== ""
            message: root.notification
            capsLock: capsLockState.locked
            slowKeys: accessibilityStatus.slowKeysEnabled ? i18ndc("plasma_shell_org.kde.plasma.desktop", "@info:status", "Slow Keys are enabled") : ""

            onTyped: {
                lockScreenRoot.uiVisible = true;
                if (!lockScreenRoot.blockUI) {
                    fadeoutTimer.restart();
                }
            }

            onPasswordResult: password => {
                checking = true;
                if (authenticator.pamTimeout) {
                    lockScreenUi.pendingPassword = password
                    mainBlock.enabled = false
                } else {
                    authenticator.respond(password)
                }
            }

            // One button per way of unlocking, shown when there is more than one.
            RowLayout {
                visible: authenticationTypeRepeater.count > 1
                spacing: 8

                Repeater {
                    id: authenticationTypeRepeater
                    model: ScreenLocker.AuthenticatorModel

                    delegate: PlasmaComponents3.Button {
                        required property int type
                        required property string iconName
                        required property bool passwordField
                        required property bool expectingPrompt
                        required property string tooltip
                        required property bool showPrompt
                        required property bool functional

                        onFunctionalChanged: {
                            if (functional) {
                                return
                            }
                            root.notification = ""
                            mainBlock.passwordInputVisible = false
                            lockScreenUi.errorShown = true
                            lockScreenUi.handleMessage(KI18n.i18ndc(
                                "plasma_shell_org.kde.plasma.desktop",
                                "@info:status",
                                "This authentication method is not functioning correctly. Please try another method, and check your system configuration."))
                        }

                        // Be careful if you remove this to ensure defunct handling is present in all scenarios (e.g. onClicked)
                        enabled: functional
                        icon.name: iconName
                        icon.color: functional ? undefined : Kirigami.Theme.negativeTextColor
                        checked: authenticator.authenticator === type
                        onClicked: {
                            authenticator.authenticator = type
                            root.notification = ""
                            mainBlock.passwordInputVisible = passwordField
                            lockScreenUi.expectingPrompt = expectingPrompt
                            lockScreenUi.showPrompt = showPrompt
                        }

                        PlasmaComponents3.ToolTip.text: tooltip
                        PlasmaComponents3.ToolTip.delay: Kirigami.Units.toolTipDelay
                        PlasmaComponents3.ToolTip.visible: hovered

                        Component.onCompleted: {
                            if (checked) {
                                clicked()
                            }
                        }
                    }
                }
            }

            Loader {
                Layout.fillWidth: true
                Layout.preferredHeight: item ? item.implicitHeight : 0
                active: config.showMediaControls
                source: "MediaControls.qml"
            }
        }

        Connections {
            target: authenticator
            ignoreUnknownSignals: true
            function onPamTimeoutChanged(): void {
                if (!authenticator.pamTimeout && lockScreenUi.pendingPassword.length > 0) {
                    authenticator.respond(lockScreenUi.pendingPassword);
                    lockScreenUi.pendingPassword = "";
                    mainBlock.enabled = true;
                }
            }
        }

        Loader {
            z: 2
            active: root.viewVisible
            source: "LockOsd.qml"
            anchors {
                horizontalCenter: parent.horizontalCenter
                bottom: parent.bottom
                bottomMargin: Kirigami.Units.gridUnit
            }
        }

        // Words are shown beside the pictures once somebody is there.
        RowLayout {
            id: footer
            anchors {
                right: parent.right
                bottom: parent.bottom
                rightMargin: lockScreenUi.wide ? 55 : 23
                bottomMargin: lockScreenUi.wide ? 48 : 20
            }
            spacing: 19

            PW.KeyboardLayoutSwitcher {
                id: keyboardLayoutSwitcher
                acceptedButtons: Qt.NoButton
                visible: hasMultipleKeyboardLayouts
                Layout.preferredWidth: layoutButton.implicitWidth
                Layout.preferredHeight: layoutButton.implicitHeight

                BloodButton {
                    id: layoutButton
                    anchors.fill: parent
                    text: keyboardLayoutSwitcher.layoutNames.longName
                    Accessible.description: i18ndc("plasma_shell_org.kde.plasma.desktop", "Button to change keyboard layout", "Switch layout")
                    onClicked: keyboardLayoutSwitcher.keyboardLayout.switchToNextLayout()
                }
            }

            BloodButton {
                picture: Qt.resolvedUrl("art/keyboard.svg")
                showText: lockScreenRoot.uiVisible
                visible: Keyboards.KWinVirtualKeyboard.available
                text: i18ndc("plasma_shell_org.kde.plasma.desktop", "Button to show/hide virtual keyboard", "Virtual Keyboard")
                onClicked: {
                    lockScreenRoot.uiVisible = true;
                    if (Keyboards.KWinVirtualKeyboard.visible) {
                        Keyboards.KWinVirtualKeyboard.active = false;
                    } else {
                        // Otherwise the password field loses focus and on-screen keyboard
                        // keystrokes get eaten
                        mainBlock.mainPasswordBox.forceActiveFocus();
                        Keyboards.KWinVirtualKeyboard.forceActivate();
                    }
                }
            }

            BloodButton {
                picture: Qt.resolvedUrl("art/sleep.svg")
                showText: lockScreenRoot.uiVisible
                visible: sessionManagement.canSuspend
                text: i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button", "Slee&p").replace("&", "")
                onClicked: sessionManagement.suspend()
            }

            BloodButton {
                picture: Qt.resolvedUrl("art/hibernate.svg")
                showText: lockScreenRoot.uiVisible
                visible: sessionManagement.canHibernate
                text: i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button", "&Hibernate").replace("&", "")
                onClicked: sessionManagement.hibernate()
            }

            BloodButton {
                picture: Qt.resolvedUrl("art/user.svg")
                showText: lockScreenRoot.uiVisible
                visible: sessionManagement.canSwitchUser
                text: i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button", "Switch &User").replace("&", "")
                onClicked: sessionManagement.switchUser()
            }

            Battery {}
        }
    }
}
