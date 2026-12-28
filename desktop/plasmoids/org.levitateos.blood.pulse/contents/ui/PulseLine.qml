import QtQuick
import QtQuick.Shapes

import "trace.js" as Trace

// The line is drawn once for each state and size. Only the small square moves:
// one walk over the line, then it stands still. Each step makes Plasma draw the
// panel again, so walking all the time would never let the computer rest.
Item {
    id: pulse

    property var look
    property bool answers
    property bool awake
    property color red
    property color bone

    readonly property real edge: height - 72
    readonly property var path: Trace.walk(look.beats, width, edge)
    readonly property real home: 0.38
    property real walked: 0
    readonly property real part: (home + walked) % 1
    readonly property bool mayMove: awake && visible && look.seconds > 0

    onMayMoveChanged: walk.running = mayMove
    onLookChanged: {
        walked = 0;
        walk.running = mayMove;
    }

    Shape {
        anchors.fill: parent
        preferredRendererType: Shape.CurveRenderer

        ShapePath {
            strokeColor: pulse.answers ? pulse.bone : "transparent"
            strokeWidth: 2
            fillColor: "transparent"
            joinStyle: ShapePath.RoundJoin
            capStyle: ShapePath.FlatCap
            PathSvg { path: pulse.answers ? Trace.answers(pulse.look.beats, pulse.width, pulse.edge) : "M0 0" }
        }
        ShapePath {
            strokeColor: pulse.red
            strokeWidth: 2
            fillColor: "transparent"
            joinStyle: ShapePath.RoundJoin
            capStyle: ShapePath.FlatCap
            PathSvg { path: Trace.svg(pulse.look.beats, pulse.width, pulse.edge) }
        }
    }

    Rectangle {
        readonly property point spot: Trace.pointAt(pulse.path, pulse.part)

        visible: pulse.look.seconds > 0
        width: 7
        height: 7
        x: Math.round(spot.x - 3.5)
        y: Math.round(spot.y - 3.5)
        color: pulse.bone
    }

    Timer {
        id: walk
        interval: 66
        repeat: true
        onTriggered: {
            pulse.walked += interval / 1000 / pulse.look.seconds;
            if (pulse.walked >= 1) {
                pulse.walked = 0;
                running = pulse.look.pause === 0;
            }
        }
    }

    Timer {
        interval: pulse.look.pause * 1000
        running: pulse.mayMove && !walk.running && pulse.look.pause > 0
        onTriggered: walk.running = true
    }
}
