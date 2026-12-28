.pragma library

// The line of the pulse. Numbers come from the drawings, for a panel 1872 wide.
// A beat is [place, height]; the place counts from the middle of the panel.
const DRAWN_WIDTH = 1872;
const rest = [[-296, 1], [24, 1], [344, 1]];
const wrong = [[-506, 1], [-406, 0.5], [-336, 1.05], [144, 1], [384, 1]];
const work = [];
for (let i = 0; i < 9; ++i) {
    work.push([-436 + i * 108, 0.9]);
}

// seconds: one walk of the small square over the line. pause: how long it then stands still.
// %1 is the root the computer does not run from.
const states = {
    rest:    { beats: rest,         seconds: 9, pause: 21, words: "",                         loud: "" },
    work:    { beats: work,         seconds: 4, pause: 0, words: "your agent is working",    loud: "" },
    ask:     { beats: [[24, 1.32]], seconds: 0, pause: 0, words: "your agent asks",          loud: "bone" },
    changes: { beats: rest,         seconds: 9, pause: 21, words: "%1 has changes",           loud: "" },
    wrong:   { beats: wrong,        seconds: 9, pause: 21, words: "%1 didn't start",          loud: "red" },
    none:    { beats: [],           seconds: 0, pause: 0, words: "",                         loud: "" }
};

function places(beats, width) {
    const squeeze = Math.min(1, width / DRAWN_WIDTH);
    return beats.map(b => [width / 2 + b[0] * squeeze, b[1]]);
}

// One beat as steps: [x, y] is a straight line, [cx, cy, x, y] a curve.
function beat(x, a, y) {
    const v = d => y + d * a;
    return [[x - 30, y], [x - 23, v(-7), x - 16, y], [x - 9, y], [x - 6, v(5)], [x, v(-30)],
            [x + 6, v(11)], [x + 10, y], [x + 18, y], [x + 27, v(-9), x + 36, y]];
}

function steps(beats, width, y) {
    let all = [[0, y]];
    for (const [x, a] of places(beats, width)) {
        all = all.concat(beat(x, a, y));
    }
    all.push([width, y]);
    return all;
}

function svg(beats, width, y) {
    return steps(beats, width, y).map((s, i) =>
        s.length === 4 ? `Q${s[0]} ${s[1]} ${s[2]} ${s[3]}` : `${i ? "L" : "M"}${s[0]} ${s[1]}`).join(" ");
}

// The second beat, in bone: the other root has something new.
function answers(beats, width, y) {
    return places(beats, width).map(b => `M${b[0] + 58} ${y} l4 3 l6 -17 l6 19 l4 -5`).join(" ") || "M0 0";
}

// Points along the line with the distance walked so far, for the square that runs over it.
function walk(beats, width, y) {
    const out = [[0, 0, y]];
    const go = (x, py) => {
        const last = out[out.length - 1];
        out.push([last[0] + Math.hypot(x - last[1], py - last[2]), x, py]);
    };
    for (const s of steps(beats, width, y).slice(1)) {
        if (s.length === 2) {
            go(s[0], s[1]);
            continue;
        }
        const from = out[out.length - 1];
        for (let i = 1; i <= 6; ++i) {
            const t = i / 6, u = 1 - t;
            go(u * u * from[1] + 2 * u * t * s[0] + t * t * s[2], u * u * from[2] + 2 * u * t * s[1] + t * t * s[3]);
        }
    }
    return out;
}

function pointAt(path, part) {
    const want = path[path.length - 1][0] * part;
    let low = 0, high = path.length - 1;
    while (high - low > 1) {
        const mid = (low + high) >> 1;
        if (path[mid][0] <= want) {
            low = mid;
        } else {
            high = mid;
        }
    }
    const a = path[low], b = path[high];
    const t = b[0] > a[0] ? (want - a[0]) / (b[0] - a[0]) : 0;
    return Qt.point(a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t);
}
