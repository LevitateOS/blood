/*
    SPDX-License-Identifier: MIT OR Apache-2.0
*/

import QtQuick
import QtQuick.Templates as T

// A square button of BLOODLOSS: text, an optional small picture before it.
// "main" is the red one, "line" has a thin border, "quiet" has none.
T.Button {
    id: button

    property string kind: "quiet"
    property url picture
    property bool showText: true
    property string family: "JetBrains Mono"

    implicitWidth: Math.max(implicitContentWidth + leftPadding + rightPadding, implicitHeight)
    implicitHeight: 36
    leftPadding: kind === "quiet" ? 9 : 20
    rightPadding: leftPadding
    focusPolicy: Qt.StrongFocus
    activeFocusOnTab: true

    font.family: family
    font.pixelSize: 13

    Accessible.name: text

    Keys.onEnterPressed: clicked()
    Keys.onReturnPressed: clicked()

    contentItem: Item {
        implicitWidth: row.implicitWidth
        implicitHeight: row.implicitHeight
        Row {
            id: row
            anchors.centerIn: parent
            spacing: 6
            Image {
                anchors.verticalCenter: parent.verticalCenter
                visible: button.picture.toString() !== ""
                source: button.picture
                width: 17
                height: 17
                sourceSize: Qt.size(34, 34)
            }
            Text {
                anchors.verticalCenter: parent.verticalCenter
                visible: button.showText && text !== ""
                text: button.text
                textFormat: Text.PlainText
                font: button.font
                color: button.kind === "main" ? "#0A0909"
                     : button.hovered || button.visualFocus || button.kind === "line" ? "#F1EEEA" : "#C9C4BF"
            }
        }
    }

    background: Rectangle {
        color: button.kind === "main" ? "#E82F4A" : button.down ? "#141111" : "transparent"
        border.width: button.kind === "line" ? 1 : button.activeFocus && button.kind === "quiet" ? 1 : 0
        border.color: button.activeFocus || button.hovered ? "#F1EEEA" : "#99938E"

        Rectangle {
            anchors.fill: parent
            anchors.margins: button.kind === "main" ? -4 : 1
            visible: button.activeFocus && button.kind !== "quiet"
            color: "transparent"
            border.width: 1
            border.color: "#F1EEEA"
        }
    }
}
