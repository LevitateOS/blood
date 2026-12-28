/*
    SPDX-License-Identifier: MIT OR Apache-2.0
*/

// The eye of the login and lock screens, open, and the line running along as
// the desktop loads.

import QtQuick
import QtQuick.Shapes
import QtQuick.Window

import org.kde.kirigami as Kirigami

Rectangle {
    id: root
    color: "#0A0909"

    property int stage

    // With animations off nothing moves: the line is there from the start.
    readonly property bool still: Kirigami.Units.longDuration <= 1
    readonly property real design: Math.min(width / 1920, height / 1080)

    // Whole screen pixels only, against the right edge where its thread leaves.
    Image {
        id: eye
        readonly property real ratio: Screen.devicePixelRatio > 0 ? Screen.devicePixelRatio : 1
        readonly property int whole: Math.max(1, Math.floor(Math.min(root.width * ratio / 960, root.height * ratio / 540)))
        source: "images/eye-open.png"
        width: 960 * whole / ratio
        height: 540 * whole / ratio
        x: Math.round((root.width - width) * ratio) / ratio
        y: Math.round((root.height - height) / 2 * ratio) / ratio
        smooth: false
    }

    // One beat: the same shape as the panel's line.
    function beat(x, b, a) {
        const p = (dx, dy) => (x + dx * a) + " " + (b + dy * a);
        return "L" + p(-30, 0) + " Q" + p(-23, -7) + " " + p(-16, 0)
            + " L" + p(-9, 0) + " L" + p(-6, 5) + " L" + p(0, -30) + " L" + p(6, 11)
            + " L" + p(10, 0) + " L" + p(18, 0) + " Q" + p(27, -9) + " " + p(36, 0);
    }

    Item {
        id: run

        readonly property real full: Math.round(760 * root.design)
        readonly property real loaded: root.still ? 1 : Math.min(1, 0.15 + root.stage * 0.17)
        readonly property real base: Math.round(40 * root.design)

        x: Math.round(24 * root.design)
        y: root.height - Math.round(72 * root.design) - base
        width: full * loaded
        height: Math.round(60 * root.design)
        clip: true

        Behavior on width {
            enabled: !root.still
            NumberAnimation {
                duration: 900
                easing.type: Easing.InOutSine
            }
        }

        Shape {
            width: run.full
            height: run.height
            preferredRendererType: Shape.CurveRenderer

            ShapePath {
                strokeColor: "#E82F4A"
                strokeWidth: 2
                fillColor: "transparent"
                joinStyle: ShapePath.RoundJoin
                PathSvg {
                    path: "M0 " + run.base + " "
                        + root.beat(300 * root.design, run.base, root.design)
                        + " L" + run.full + " " + run.base
                }
            }
        }
    }
}
