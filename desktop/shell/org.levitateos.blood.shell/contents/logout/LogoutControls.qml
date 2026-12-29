/*
    SPDX-FileCopyrightText: 2014 Aleix Pol Gonzalez <aleixpol@blue-systems.com>

    SPDX-License-Identifier: GPL-2.0-or-later
*/

// Plasma's LogoutControls.qml in the BLOODLOSS look: the same actions, words
// and countdown.

import QtQuick

import org.kde.kirigami as Kirigami

import org.kde.plasma.private.sessions

import "timer.js" as AutoTriggerTimer

Item {
    id: controls
    anchors.fill: parent

    readonly property Item hostRoot: parent
    readonly property bool showAllOptions: sdtype === ShutdownType.ShutdownTypeDefault
    readonly property bool wide: width > 1600
    readonly property real side: wide ? 96 : width > 1100 ? 64 : 40
    readonly property real design: Math.min(width / 1920, height / 1080)
    // The line of the picture, behind: the question stands over it, the rest
    // under it.
    readonly property int whole: Math.max(1, Math.floor(Math.min(width / 960, height / 540)))
    readonly property real line: Math.round((height - 540 * whole) / 2) + 262 * whole

    opacity: 0
    onHostRootChanged: fadeIn.restart()

    NumberAnimation {
        id: fadeIn
        target: controls
        property: "opacity"
        from: 0
        to: 1
        duration: Kirigami.Units.longDuration
        easing.type: Easing.InOutQuad
    }

    // For showing an "other users are logged in" hint
    SessionsModel {
        id: otherSessionsModel

        // In case the default values ever change
        includeUnusedSessions: false
        includeOwnSession: false
    }

    FontLoader { id: serif; source: Qt.resolvedUrl("../fonts/BloodLossTitle.ttf") }
    FontLoader { source: Qt.resolvedUrl("../fonts/JetBrainsMono.ttf") }
    FontLoader { source: Qt.resolvedUrl("../fonts/Inter-Regular.ttf") }

    function plain(label) {
        return label.replace("&", "");
    }

    Text {
        id: title
        x: controls.side
        // Tall and narrow, as the clock is. The top of the letters is where
        // the drawing has it.
        font.family: serif.name
        font.pixelSize: Math.round(Math.max(64, 150 * controls.design))
        font.capitalization: Font.AllUppercase
        renderType: Text.NativeRendering
        color: "#F1EEEA"
        textFormat: Text.PlainText
        y: Math.round(Math.max(16, 115 * controls.design) - (titleFont.ascent + capital.tightBoundingRect.y))
        FontMetrics { id: titleFont; font: title.font }
        TextMetrics { id: capital; font: title.font; text: "H" }
        text: {
            switch (sdtype) {
            case ShutdownType.ShutdownTypeReboot:
                return controls.plain(i18nd("plasma_shell_org.kde.plasma.desktop", "&Restart")) + "?";
            case ShutdownType.ShutdownTypeHalt:
                return controls.plain(i18nd("plasma_shell_org.kde.plasma.desktop", "&Shut Down")) + "?";
            case ShutdownType.ShutdownTypeNone:
                return controls.plain(i18nd("plasma_shell_org.kde.plasma.desktop", "&Log Out")) + "?";
            default:
                return "Leaving?";
            }
        }
    }

    component Note : Text {
        width: Math.min(implicitWidth, notes.width)
        font.family: "Inter"
        font.pixelSize: controls.wide ? 24 : 18
        lineHeight: 1.3
        color: "#C9C4BF"
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
    }

    Column {
        id: notes
        x: controls.side
        y: Math.round(Math.min(controls.line + 76 * controls.design, controls.height - height - 24))
        width: Math.min(controls.wide ? 900 : 720, controls.width - 2 * controls.side)
        spacing: controls.wide ? 20 : 14

        Note {
            visible: controls.hostRoot !== null && controls.hostRoot.countingDown
            text: {
                if (!controls.hostRoot) {
                    return "";
                }
                switch (sdtype) {
                    case ShutdownType.ShutdownTypeReboot:
                        return softwareUpdatePending ? i18ndp("plasma_shell_org.kde.plasma.desktop", "Installing software updates and restarting in 1 second", "Installing software updates and restarting in %1 seconds", controls.hostRoot.remainingTime)
                        : i18ndp("plasma_shell_org.kde.plasma.desktop", "Restarting in 1 second", "Restarting in %1 seconds", controls.hostRoot.remainingTime);
                    case ShutdownType.ShutdownTypeNone:
                        return i18ndp("plasma_shell_org.kde.plasma.desktop", "Logging out in 1 second", "Logging out in %1 seconds", controls.hostRoot.remainingTime);
                    case ShutdownType.ShutdownTypeHalt:
                    default:
                        return softwareUpdatePending ? i18ndp("plasma_shell_org.kde.plasma.desktop", "Installing software updates and shutting down in 1 second", "Installing software updates and shutting down in %1 seconds", controls.hostRoot.remainingTime)
                        : i18ndp("plasma_shell_org.kde.plasma.desktop", "Shutting down in 1 second", "Shutting down in %1 seconds", controls.hostRoot.remainingTime);
                }
            }
        }

        Note {
            visible: otherSessionsModel.count > 0 && (sdtype !== ShutdownType.ShutdownTypeNone || controls.showAllOptions)
            text: i18ndp("plasma_shell_org.kde.plasma.desktop",
                         "One other user is currently logged in. If the computer is shut down or restarted, that user may lose work.",
                         "%1 other users are currently logged in. If the computer is shut down or restarted, those users may lose work.",
                         otherSessionsModel.count)
        }

        Note {
            visible: rebootToFirmwareSetup
            text: isUefi ? i18nd("plasma_shell_org.kde.plasma.desktop", "When restarted, the computer will enter UEFI firmware settings.")
                         : i18nd("plasma_shell_org.kde.plasma.desktop", "When restarted, the computer will enter the firmware setup screen.")
        }

        Note {
            visible: rebootToBootLoaderMenu
            text: i18nd("plasma_shell_org.kde.plasma.desktop", "When restarted, the computer will enter the boot loader menu.")
        }

        Note {
            visible: rebootToBootLoaderEntry != ""
            text: i18ndc("plasma_shell_org.kde.plasma.desktop", "%1 is a boot loader entry", "When restarted, the computer will switch to %1.", rebootToBootLoaderEntry)
        }

        Flow {
            id: buttons
            width: controls.width - 2 * controls.side
            spacing: 14
            topPadding: 6

            component Action : BloodButton {
                property bool main: false
                kind: main ? "main" : "line"
                implicitHeight: controls.wide ? 56 : 48
                font.pixelSize: controls.wide ? 18 : 15
                text: ""
                Keys.onPressed: event => {
                    AutoTriggerTimer.cancelAutoTrigger();
                    event.accepted = false;
                }
                Keys.onLeftPressed: nextItemInFocusChain(false).forceActiveFocus(Qt.BacktabFocusReason)
                Keys.onRightPressed: nextItemInFocusChain(true).forceActiveFocus(Qt.TabFocusReason)
                Component.onCompleted: if (main) forceActiveFocus()
            }

            function lower(label) {
                return controls.plain(label).toLocaleLowerCase(Qt.locale());
            }

            Action {
                objectName: "suspendButton"
                text: buttons.lower(controls.showAllOptions ? i18ndc("plasma_shell_org.kde.plasma.desktop", "Suspend to RAM", "Slee&p")
                                                            : i18ndc("plasma_shell_org.kde.plasma.desktop", "Suspend to RAM", "Slee&p Now"))
                onClicked: controls.hostRoot.sleepRequested()
                visible: spdMethods.SuspendState && controls.showAllOptions
            }
            Action {
                objectName: "hibernateButton"
                text: buttons.lower(controls.showAllOptions ? i18nd("plasma_shell_org.kde.plasma.desktop", "&Hibernate")
                                                            : i18nd("plasma_shell_org.kde.plasma.desktop", "&Hibernate Now"))
                onClicked: controls.hostRoot.hibernateRequested()
                visible: spdMethods.HibernateState && controls.showAllOptions
            }
            Action {
                objectName: "rebootButton"
                main: sdtype === ShutdownType.ShutdownTypeReboot
                text: {
                    if (softwareUpdatePending) {
                        return buttons.lower(i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button Keep short", "Install Updates and Restart"))
                    }
                    return buttons.lower(controls.showAllOptions ? i18nd("plasma_shell_org.kde.plasma.desktop", "&Restart")
                                                                 : i18nd("plasma_shell_org.kde.plasma.desktop", "&Restart Now"))
                }
                onClicked: {
                    if (softwareUpdatePending) {
                        controls.hostRoot.rebootUpdateRequested();
                    } else {
                        controls.hostRoot.rebootRequested();
                    }
                }
                visible: maysd && (sdtype === ShutdownType.ShutdownTypeReboot || controls.showAllOptions)
            }
            Action {
                objectName: "rebootWithoutUpdatesButton"
                text: buttons.lower(controls.showAllOptions ? i18nd("plasma_shell_org.kde.plasma.desktop", "&Restart")
                                                            : i18nd("plasma_shell_org.kde.plasma.desktop", "&Restart Now"))
                onClicked: controls.hostRoot.rebootRequested()
                visible: maysd && softwareUpdatePending && (sdtype === ShutdownType.ShutdownTypeReboot || controls.showAllOptions)
            }
            Action {
                objectName: "shutdownButton"
                main: sdtype === ShutdownType.ShutdownTypeHalt || controls.showAllOptions
                text: {
                    if (softwareUpdatePending) {
                        return buttons.lower(i18ndc("plasma_shell_org.kde.plasma.desktop", "@action:button Keep short", "Install Updates and Shut Down"))
                    }
                    return buttons.lower(controls.showAllOptions ? i18nd("plasma_shell_org.kde.plasma.desktop", "&Shut Down")
                                                                 : i18nd("plasma_shell_org.kde.plasma.desktop", "&Shut Down Now"))
                }
                onClicked: {
                    if (softwareUpdatePending) {
                        controls.hostRoot.haltUpdateRequested();
                    } else {
                        controls.hostRoot.haltRequested();
                    }
                }
                visible: maysd && (sdtype === ShutdownType.ShutdownTypeHalt || controls.showAllOptions)
            }
            Action {
                objectName: "shutdownWithoutUpdatesButton"
                text: buttons.lower(controls.showAllOptions ? i18nd("plasma_shell_org.kde.plasma.desktop", "&Shut Down")
                                                            : i18nd("plasma_shell_org.kde.plasma.desktop", "&Shut Down Now"))
                onClicked: controls.hostRoot.haltRequested()
                visible: maysd && softwareUpdatePending && (sdtype === ShutdownType.ShutdownTypeHalt || controls.showAllOptions)
            }
            Action {
                objectName: "logoutButton"
                main: sdtype === ShutdownType.ShutdownTypeNone
                text: buttons.lower(controls.showAllOptions ? i18nd("plasma_shell_org.kde.plasma.desktop", "&Log Out")
                                                            : i18nd("plasma_shell_org.kde.plasma.desktop", "&Log Out Now"))
                onClicked: controls.hostRoot.logoutRequested()
                visible: canLogout && (sdtype === ShutdownType.ShutdownTypeNone || controls.showAllOptions)
            }
            Action {
                objectName: "cancelButton"
                kind: "quiet"
                text: buttons.lower(i18nd("plasma_shell_org.kde.plasma.desktop", "&Cancel"))
                onClicked: controls.hostRoot.cancelRequested()
            }
        }
    }
}
