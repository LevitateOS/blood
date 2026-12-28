/*
    SPDX-FileCopyrightText: 2014 Aleix Pol Gonzalez <aleixpol@blue-systems.com>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

// Plasma's Logout.qml with the BloodLoss ground. What it asks for, and when,
// is Plasma's.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Window

import "timer.js" as AutoTriggerTimer
import "controlsowner.js" as ControlsOwner

Item {
    id: root

    signal logoutRequested()
    signal haltRequested()
    signal haltUpdateRequested()
    signal suspendRequested(int spdMethod)
    signal rebootRequested()
    signal rebootRequested2(int opt)
    signal rebootUpdateRequested()
    signal cancelRequested()
    signal lockScreenRequested()
    signal cancelSoftwareUpdateRequested()

    function sleepRequested() {
        root.suspendRequested(2);
    }

    function hibernateRequested() {
        root.suspendRequested(4);
    }

    property real timeout: 30
    property real remainingTime: root.timeout
    readonly property bool countingDown: countDownTimer.running

    property var currentAction: {
        switch (sdtype) {
        case ShutdownType.ShutdownTypeReboot:
            return () => softwareUpdatePending ? rebootUpdateRequested() : rebootRequested();
        case ShutdownType.ShutdownTypeHalt:
            return () => softwareUpdatePending ? haltUpdateRequested() : haltRequested();
        default:
            return () => logoutRequested();
        }
    }

    readonly property bool showAllOptions: sdtype === ShutdownType.ShutdownTypeDefault

    Component {
        id: controlsComponent
        LogoutControls {}
    }

    function ensureControlsExist() {
        if (!ControlsOwner.controls) {
            ControlsOwner.controls = controlsComponent.createObject(root);
        }
    }

    Component.onCompleted: ensureControlsExist()

    HoverHandler {
        onHoveredChanged: {
            if (hovered) {
                if (root.Window.window) {
                    root.Window.window.requestActivate();
                }
                if (ControlsOwner.controls && ControlsOwner.controls.parent !== root) {
                    ControlsOwner.controls.parent = root;
                }
            }
        }
    }

    QQC2.Action {
        onTriggered: root.cancelRequested()
        shortcut: "Escape"
    }

    onRemainingTimeChanged: {
        if (remainingTime <= 0) {
            (currentAction)();
        }
    }

    Timer {
        id: countDownTimer
        running: !showAllOptions
        repeat: true
        interval: 1000
        onTriggered: remainingTime--
        Component.onCompleted: {
            AutoTriggerTimer.addCancelAutoTriggerCallback(function() {
                countDownTimer.running = false;
            });
        }
    }

    Rectangle {
        anchors.fill: parent
        color: "#0A0909"
    }

    // The hand that holds the line, in whole screen pixels against the right
    // edge; on a wider screen the line goes on to the left edge.
    Image {
        id: hand
        readonly property real ratio: Screen.devicePixelRatio > 0 ? Screen.devicePixelRatio : 1
        readonly property int whole: Math.max(1, Math.floor(Math.min(root.width * ratio / 960, root.height * ratio / 540)))
        source: Qt.resolvedUrl("art/hand.png")
        width: 960 * whole / ratio
        height: 540 * whole / ratio
        x: Math.round((root.width - width) * ratio) / ratio
        y: Math.round((root.height - height) / 2 * ratio) / ratio
        smooth: false
    }
    Rectangle {
        x: 0
        y: hand.y + 261 * hand.whole / hand.ratio
        width: Math.max(0, hand.x)
        height: 2 * hand.whole / hand.ratio
        color: "#E82F4A"
    }

    MouseArea {
        anchors.fill: parent
        onClicked: root.cancelRequested()
    }
}
