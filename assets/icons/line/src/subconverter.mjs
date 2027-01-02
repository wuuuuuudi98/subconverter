// Copyright (c) 2026 Kubai087. Licensed under the Kubai Icons License; see LICENSE.
// The linear icon set for subconverter: 40 icons on the 24 grid, drawn with kit.mjs and
// parts.mjs by the rules in GUIDE.md. Every icon is written for subconverter's interface
// (subscription conversion, profiles/spaces, proxy chains, routing rules and admin console).
import { n, P, S, D, cup, arch, gear, gapAngle, rimmed } from './parts.mjs';
import { counterOf, shell, solid, line } from './kit.mjs';

const DEG = Math.PI / 180;
const GLOBE_LON = +(Math.asin(4.95 / 9.75) / DEG).toFixed(2);

const unit = (x, y) => { const l = Math.hypot(x, y); return [x / l, y / l]; };
const headPts = ([x, y], [ux, uy], L) => { const vx = -uy, vy = ux; return [[x - L * (ux + vx), y - L * (uy + vy)], [x, y], [x - L * (ux - vx), y - L * (uy - vy)]]; };
const arrow = (g, tail, tip, L) => { const u = unit(tip[0] - tail[0], tip[1] - tail[1]); return g.seg(tail[0], tail[1], tip[0], tip[1]) + g.pl(headPts(tip, u, L)); };
const curveHead = (cx, cy, r, a, cw, L = 3.85) => {
  const k = Math.SQRT1_2, rad = (a * Math.PI) / 180, E = [cx + r * Math.cos(rad), cy + r * Math.sin(rad)];
  const turn = (L * k) / (2 * r), dir = cw ? rad + Math.PI / 2 - turn : rad - Math.PI / 2 + turn;
  const t = [Math.cos(dir), Math.sin(dir)], nr = [-t[1], t[0]];
  return [[E[0] - L * k * (t[0] + nr[0]), E[1] - L * k * (t[1] + nr[1])], E, [E[0] - L * k * (t[0] - nr[0]), E[1] - L * k * (t[1] - nr[1])]];
};

// Chevron: legs 8 along and 8 across, 90° opening, same shape for every chevron.
const CV = 8;
const chevron = (label, dir, axis) => ({
  label, key: 'square',
  plan: '主体：折角，两条腿各沿方向和横向 8，开口 90°',
  weights: { [P]: 1 },
  draw() {
    const u = dir === 'down' ? [0, 1] : dir === 'up' ? [0, -1] : [1, 0], v = [-u[1], u[0]];
    const c = 4, V = [12 + u[0] * c, 12 + u[1] * c], B = [V[0] - u[0] * CV, V[1] - u[1] * CV];
    return [line(`M${n(B[0] + v[0] * CV)} ${n(B[1] + v[1] * CV)}L${n(V[0])} ${n(V[1])}L${n(B[0] - v[0] * CV)} ${n(B[1] - v[1] * CV)}`, { n: 'chev', role: P })];
  },
  fx: { t: 'keys', on: 'all', x: axis === 'x' ? [1.6, -0.3] : [0, 0], y: axis === 'y' ? [1.6 * (dir === 'down' ? 1 : -1), -0.3 * (dir === 'down' ? 1 : -1)] : [0, 0] },
  allow: { keyline: '折角本身宽 18，所有折角同一个形状', size: '折角是一笔折线，凸包是扁的三角形' }
});

const SH = { x0: 3, x1: 21, y0: 1, c: 4.25, ys: 12, yb: 23 };
function shieldPath(g) {
  const { h } = g, x0 = SH.x0 + h, x1 = SH.x1 - h, y0 = SH.y0 + h, c = SH.c - h, ys = SH.ys, yt = SH.yb - h;
  const dx = 12 - x0, dy = yt - ys, R = n((dx * dx + dy * dy) / (2 * dx));
  return g.bent([[x0, y0 + c], [x0, y0, g.arcOf(g.round(c))], [x1, y0, g.arcOf(c)], [x1, ys]]) + `A${R} ${R} 0 0 1 12 ${n(yt)}A${R} ${R} 0 0 1 ${n(x0)} ${ys}Z`;
}

export const SET_ICONS = {
  // --- Subscription & conversion -------------------------------------------------------------
  convert: {
    label: '订阅转换', key: 'square', fit: 'x', light: [],
    plan: '主体：上下两支方向相反的箭头（上向右、下向左），表示订阅格式转换，两支箭头同属一个符号',
    weights: { [P]: 1 },
    draw(g) {
      const { h } = g, a = 2 + h, b = 22 - h, L = 4;
      return [
        line(arrow(g, [a, 7], [b, 7], L), { n: 'top', role: P }),
        line(arrow(g, [b, 17], [a, 17], L), { n: 'bottom', role: P })
      ];
    },
    fx: [{ t: 'keys', on: ['top'], x: [1.2, -0.2] }, { t: 'keys', on: ['bottom'], x: [-1.2, 0.2] }]
  },
  link: {
    label: '订阅链接', key: 'landscape', fit: 'x', light: [],
    plan: '主体：左右两个链环，开口相对；辅助：连接杆（同属一条链接，保持同色）',
    weights: { [P]: 0.8, [S]: 0.2 },
    draw(g) {
      const { h } = g, y0 = 5 + h, y1 = 19 - h, r = (y1 - y0) / 2, lx = 1 + h + r, rx = 23 - h - r, ex = n(10.25 - (g.s - 2) * 0.5);
      return [
        line(`M${ex} ${n(y0)}H${n(lx)}A${n(r)} ${n(r)} 0 0 0 ${n(lx)} ${n(y1)}H${ex}`, { n: 'left', role: P }),
        line(`M${24 - ex} ${n(y0)}H${n(rx)}A${n(r)} ${n(r)} 0 0 1 ${n(rx)} ${n(y1)}H${24 - ex}`, { n: 'right', role: P }),
        line(g.seg(7.5, 12, 16.5, 12), { n: 'bar', role: S })
      ];
    },
    area: (g) => { const { h } = g, y0 = 5 + h, y1 = 19 - h, r = (y1 - y0) / 2, ex = 10.25 - (g.s - 2) * 0.5; return [{ n: 'left', d: g.rr(1 + h, y0, ex - 1 - h, y1 - y0, [r, 0, 0, r]) }, { n: 'right', d: g.rr(24 - ex, y0, 23 - h - (24 - ex), y1 - y0, [0, r, r, 0]) }]; },
    fx: [{ t: 'keys', on: ['left'], x: [-1, 0.2] }, { t: 'keys', on: ['right'], x: [1, -0.2] }]
  },
  copy: {
    label: '复制', key: 'square',
    plan: '主体：前面一张圆角方页；辅助：后面露出的一角',
    weights: { [P]: 0.62, [S]: 0.38 },
    draw(g, ctx) {
      const c = 3.5, e = ctx?.variant === 'fill' ? Math.min(c, 5 - g.g) : c;
      return [shell(g.box(2, 2, 15, 15, [c, e, c, e]), { n: 'back', role: S }), shell(g.box(7, 7, 15, 15, c), { n: 'front', role: P, occ: true })];
    },
    fx: [{ t: 'keys', on: ['front'], x: [1], y: [1] }, { t: 'keys', on: ['back'], x: [-0.9], y: [-0.9] }]
  },
  check: {
    label: '完成', key: 'square', fit: 'x',
    plan: '主体：对勾，放大到方框参考线的宽度',
    weights: { [P]: 1 },
    draw(g) {
      const k = (20 - g.s) / 9.59, CHECK = [[7.2, 12.4], [10.57, 15.77], [16.79, 8.94]];
      return [line(g.pl(CHECK.map(([x, y]) => [12 + (x - 12) * k, 11.7 + (y - 12.355) * k])), { n: 'check', role: P })];
    },
    allow: { size: '对勾是一笔折线，凸包是细长的三角形' },
    fx: { t: 'draw', on: ['check'] }
  },
  send: {
    label: '导入客户端', key: 'live', ends: 'in', nudge: [-0.05, 0.1],
    plan: '主体：纸飞机轮廓；细节：机身折线（只画到机身一半多一点）',
    weights: { [P]: 0.85, [D]: 0.15 },
    draw(g) {
      const { h } = g, T = [23.8 - h, 0.2 + h], A = [-1.4 + h, 10.46], B = [13.55, 25.4 - h], Cc = [10.34, 13.66], F = [Cc[0] + (T[0] - Cc[0]) * 0.55, Cc[1] + (T[1] - Cc[1]) * 0.55];
      return [shell(g.polygon([A, T, B, Cc], [1.2, 1.2, 1.2, 0.5]), { n: 'plane', role: P }), line(g.seg(Cc[0], Cc[1], F[0], F[1]), { n: 'fold', role: D, on: 'plane' })];
    },
    fx: { t: 'keys', on: 'all', x: [3.5, -3.5], y: [-3.5, 3.5], a: [0, 0], s: [0.62, 0.62] }
  },
  upload: {
    label: '上传', key: 'square', anchor: 'base', light: ['shaft', 'head'],
    plan: '主体：向上的箭头；辅助：托盘',
    weights: { [P]: 0.46, [S]: 0.54 },
    draw(g) {
      const { h } = g, top = 2 + h, L = 5.5;
      return [
        line(cup(2 + h, 14, 22 - h, 22 - h, 7 - h), { n: 'tray', role: S }),
        line(g.seg(12, 16.2, 12, top), { n: 'shaft', role: P }),
        line(g.pl([[12 - L, top + L], [12, top], [12 + L, top + L]]), { n: 'head', role: P })
      ];
    },
    area: (g) => [{ n: 'tray', d: g.rr(2 + g.h, 14, 20 - g.s, 22 - g.h - 14, [0, 0, 7 - g.h, 7 - g.h]) }],
    fx: { t: 'draw', on: ['shaft', 'head'] }
  },
  download: {
    label: '下载', key: 'square', anchor: 'base', light: ['shaft', 'head'],
    plan: '主体：向下的箭头；辅助：托盘',
    weights: { [P]: 0.46, [S]: 0.54 },
    draw(g) {
      const { h } = g, tip = 16.2, L = 5.5;
      return [
        line(cup(2 + h, 14, 22 - h, 22 - h, 7 - h), { n: 'tray', role: S }),
        line(g.seg(12, 2 + h, 12, tip), { n: 'shaft', role: P }),
        line(g.pl([[12 - L, tip - L], [12, tip], [12 + L, tip - L]]), { n: 'head', role: P })
      ];
    },
    area: (g) => [{ n: 'tray', d: g.rr(2 + g.h, 14, 20 - g.s, 22 - g.h - 14, [0, 0, 7 - g.h, 7 - g.h]) }],
    fx: { t: 'draw', on: ['shaft', 'head'] }
  },
  refresh: {
    label: '刷新 / 重载', key: 'square', light: [],
    plan: '主体：几乎一整圈的圆弧，缺口在右上；辅助：圆弧顶端沿弦回转的箭头头部',
    weights: { [P]: 0.8, [S]: 0.2 },
    draw(g) {
      const { h } = g, a1 = -55, R = 9.25, cx = 11.75, cy = 12.75, r = R - h;
      const pts = curveHead(cx, cy, r, a1, true);
      return [line(g.arc(cx, cy, r, a1 - 360 + gapAngle(g, r), a1), { n: 'arc', role: P }), line(g.pl(pts), { n: 'head', role: S })];
    },
    area: (g) => [{ n: 'arc', d: g.circ(11.75, 12.75, 9.25 - g.h) }],
    allow: { keyline: '箭头头部伸出圆弧；圆直径 18.5，下移留出头部的位置' },
    fx: { t: 'rotate', on: 'all', deg: 360, dip: 0.07 }
  },
  'external-link': {
    label: '打开链接', key: 'square', anchor: 'base', light: ['arrow'],
    plan: '主体：从盒子里向右上伸出的箭头；辅助：右上角开口的盒子',
    weights: { [P]: 0.4, [S]: 0.6 },
    draw(g) {
      const { h } = g, c = 6 - h, x0 = 2 + h, x1 = 19 - h, y0 = 5 + h, y1 = 22 - h;
      return [
        line(g.bent([[11, y0], [x0, y0, g.arcOf(c)], [x0, y1, g.arcOf(c)], [x1, y1, g.arcOf(c)], [x1, 13]]), { n: 'box', role: S }),
        line(arrow(g, [10, 14], [22 - h, 2 + h], 4.5), { n: 'arrow', role: P })
      ];
    },
    area: (g) => [{ n: 'box', d: g.rr(2 + g.h, 5 + g.h, 17 - g.s, 17 - g.s, 6 - g.h) }],
    fx: { t: 'keys', on: ['arrow'], x: [1.2, -0.2], y: [-1.2, 0.2] }
  },

  // --- Theme & navigation ---------------------------------------------------------------------
  sun: {
    label: '浅色主题', key: 'circle',
    plan: '主体：日轮；辅助：八道光芒',
    weights: { [P]: 0.57, [S]: 0.43 },
    draw(g) {
      const rays = [];
      for (let i = 0; i < 8; i++) { const a = (i * 45 * Math.PI) / 180, c = Math.cos(a), s0 = Math.sin(a); rays.push(g.span(12 + 8.3 * c, 12 + 8.3 * s0, 12 + 11 * c, 12 + 11 * s0)); }
      return [shell(g.ring(12, 12, 5.75), { n: 'core', role: P }), line(rays.join(''), { n: 'rays', role: S })];
    },
    fx: [{ t: 'rotate', on: ['rays'], deg: 45 }, { t: 'keys', on: ['core'], o: [12, 12], s: [0.86, 1] }]
  },
  moon: {
    label: '深色主题', key: 'circle', nudge: [0.45, -0.4],
    plan: '主体：新月（两段圆弧围成的闭合形）',
    weights: { [P]: 1 },
    draw(g) {
      const { h } = g, R = 10.6 - h, c = [12.45, 11.55], b = [19.19, 4.81], rb = 8.36;
      const dx = b[0] - c[0], dy = b[1] - c[1], Dd = Math.hypot(dx, dy), a = (R * R - rb * rb + Dd * Dd) / (2 * Dd), hh = Math.sqrt(R * R - a * a);
      const mx = c[0] + (a * dx) / Dd, my = c[1] + (a * dy) / Dd, p1 = [mx + (hh * dy) / Dd, my - (hh * dx) / Dd], p2 = [mx - (hh * dy) / Dd, my + (hh * dx) / Dd];
      const p = (q) => `${n(q[0])} ${n(q[1])}`;
      return [shell(`M${p(p1)}A${n(R)} ${n(R)} 0 1 0 ${p(p2)}A${rb} ${rb} 0 0 1 ${p(p1)}Z`, { n: 'moon', role: P })];
    },
    allow: { keyline: '新月的缺口在右上，外接框比圆小' },
    fx: { t: 'wiggle', on: 'all', o: [12, 12], deg: 12, hz: 2.2 }
  },
  'chevron-down': chevron('展开', 'down', 'y'),
  'chevron-up': chevron('收起', 'up', 'y'),
  'chevron-right': chevron('进入 / 展开', 'right', 'x'),
  'arrow-left': {
    label: '返回', key: 'square', fit: 'x', nudge: [0.25, 0], light: [],
    plan: '主体：向左的箭头，杆与头一笔连成，头部与单支箭头相同',
    weights: { [P]: 1 },
    draw(g) {
      const { h } = g, k = 9 - h, L = 7.5, tail = [12 + (k - 0.7) + 0.25, 12], tip = [12 - (k - 0.7) + 0.25, 12];
      return [line(arrow(g, tail, tip, L), { n: 'arrow', role: P })];
    },
    allow: { size: '单支箭头凸包细长', keyline: '杆长按 18 画，两端离方框参考线 1' },
    fx: { t: 'keys', on: 'all', x: [-1.2, 0.3], y: [0, 0] }
  },
  x: {
    label: '关闭 / 移除', key: 'square', light: [],
    plan: '主体：叉号，外框 18（斜线比横竖线显长）',
    weights: { [P]: 1 },
    draw(g) { const k = 9 - g.h; return [line(g.seg(12 - k, 12 - k, 12 + k, 12 + k) + g.seg(12 + k, 12 - k, 12 - k, 12 + k), { n: 'x', role: P })]; },
    allow: { keyline: '叉号是两条斜线，外框 18' },
    fx: { t: 'rotate', on: ['x'], deg: 90, o: [12, 12] }
  },
  plus: {
    label: '新建 / 添加', key: 'square', light: [],
    plan: '主体：加号，画到方块参考线 2..22',
    weights: { [P]: 1 },
    draw(g) { return [line(g.span(12, 2, 12, 22) + g.span(2, 12, 22, 12), { n: 'plus', role: P })]; },
    allow: { size: '加号只有两条线，凸包是菱形' },
    fx: { t: 'rotate', on: ['plus'], deg: 90, o: [12, 12] }
  },
  search: {
    label: '搜索', key: 'square', light: [],
    plan: '主体：镜片圆环；辅助：45° 手柄（同一物体同色）',
    weights: { [P]: 0.84, [S]: 0.16 },
    draw(g) {
      const R = 9.5, c = 11, k = (R - g.h) / Math.SQRT2;
      return [shell(g.ring(c, c, R), { n: 'lens', role: P }), rimmed(g, c, c, R, 'lens', P), line(g.seg(c + k, c + k, 22 - g.h, 22 - g.h), { n: 'handle', role: S })];
    },
    allow: { keyline: '镜片伸出方块参考线 0.5' },
    fx: { t: 'orbit', on: 'all', R: 0.9 }
  },
  'log-out': {
    label: '退出登录', key: 'square', nudge: [1, 0], light: ['arrow'],
    plan: '主体：向右走出门框的箭头；辅助：左侧门框',
    weights: { [P]: 0.45, [S]: 0.55 },
    draw(g) {
      const { h } = g, c = 4.5 - h, xl = 3 + h, y0 = 2 + h, y1 = 22 - h;
      return [
        line(g.bent([[11, y0], [xl, y0, g.arcOf(c)], [xl, y1, g.arcOf(c)], [11, y1]]), { n: 'door', role: S }),
        line(arrow(g, [10, 12], [23 - h, 12], 5.5), { n: 'arrow', role: P })
      ];
    },
    area: (g) => [{ n: 'door', d: g.rr(3 + g.h, 2 + g.h, 8 - g.h, 20 - g.s, [4.5 - g.h, 0, 0, 4.5 - g.h]) }],
    fx: { t: 'keys', on: ['arrow'], x: [0.8, -0.2] }
  },

  // --- Nodes, rules & routing ----------------------------------------------------------------
  server: {
    label: '节点 / 服务器', key: 'square',
    plan: '主体：机柜外框；细节：分隔线、指示灯与槽线',
    weights: { [P]: 0.62, [D]: 0.38 },
    draw(g, ctx) {
      const { s, h } = g, r = Math.min(g.dr * 0.7, 1.15), fill = ctx?.variant === 'fill', dy = fill ? 1 + h / 2 : 0, xs = 22 - s - counterOf(s) - h;
      const x = fill ? Math.max(Math.min(8, 12 - 1.5 * s - r), 2 + s + r) : 8, y0 = 8 - dy, y1 = 16 + dy;
      return [
        shell(g.box(2, 2, 20, 20, 4.5), { n: 'rack', role: P }),
        line(g.seg(2 + s, 12, 22 - s, 12), { n: 'shelf', role: D, on: 'rack', ends: 'out' }),
        solid(g.circ(x, y0, r), { n: 'd0', role: D, on: 'rack', vc: 0 }),
        solid(g.circ(x, y1, r), { n: 'd1', role: D, on: 'rack', vc: 1 }),
        line(g.seg(12, y0, xs, y0) + g.seg(12, y1, xs, y1), { n: 'slots', role: D, on: 'rack', ends: 'in' })
      ];
    },
    fx: { t: 'variable', on: ['d0', 'd1'], mode: 'iterative' }
  },
  layers: {
    label: '节点来源', key: 'square',
    plan: '主体：最上面一层扁菱形；辅助：下面两层露出的折边',
    weights: { [P]: 0.5, [S]: 0.5 },
    draw(g) {
      const hd = 4.4, yc = 7.22, d = 4.6, xe = 3, k = 0.42 + 0.08 * g.square;
      const w = g.style?.join === 'miter' ? Math.min(hd / k, 11 - g.h / Math.sin(Math.atan(k))) : hd / k;
      const fold = (dy) => g.pl([[xe, yc + hd + dy - (12 - xe) * k], [12, yc + hd + dy], [24 - xe, yc + hd + dy - (12 - xe) * k]]);
      return [line(fold(2 * d), { n: 'l3', role: S }), line(fold(d), { n: 'l2', role: S }), shell(g.polygon([[12 - w, yc], [12, yc - hd], [12 + w, yc], [12, yc + hd]], [1.2, 1.5, 1.2, 1.5]), { n: 'top', role: P })];
    },
    fx: [{ t: 'keys', on: ['top'], y: [-1.2, 0.3], ms: 320 }, { t: 'keys', on: ['l2'], y: [-0.6, 0.15], ms: 320 }]
  },
  'proxy-chain': {
    label: '代理链', key: 'square', light: [],
    plan: '主体：沿对角线依次相连的三个中继节点圆环（流量逐跳经过落地与前置节点）',
    weights: { [P]: 1 },
    draw(g) {
      const R = 3.2, r = R - g.h, nodes = [[5.2, 18.8], [12, 12], [18.8, 5.2]];
      const wires = [0, 1].map((i) => {
        const [x1, y1] = nodes[i], [x2, y2] = nodes[i + 1], u = unit(x2 - x1, y2 - y1);
        return g.seg(x1 + u[0] * r, y1 + u[1] * r, x2 - u[0] * r, y2 - u[1] * r);
      });
      return [
        line(wires.join(''), { n: 'wires', role: P, part: 'chain' }),
        ...nodes.map(([x, y], i) => shell(g.ring(x, y, R), { n: `r${i}`, role: P, part: 'chain' }))
      ];
    },
    fx: { t: 'keys', on: ['r0', 'r1', 'r2'], by: true, s: [1, 1.2, 1], stagger: 80, ms: 280 },
    allow: { size: '三个中继节点排成一条对角细链，凸包是窄带' }
  },
  'layout-grid': {
    label: '节点组 / 策略组', key: 'square', light: [],
    plan: '主体：四个圆角方块，两行两列',
    weights: { [P]: 1 },
    draw(g) {
      const boxes = [[2, 2, 11, 11], [13, 2, 22, 11], [2, 13, 11, 22], [13, 13, 22, 22]];
      return boxes.map(([x0, y0, x1, y1], i) => shell(g.box(x0, y0, x1 - x0, y1 - y0, [[x0 === 2, y0 === 2], [x1 === 22, y0 === 2], [x1 === 22, y1 === 22], [x0 === 2, y1 === 22]].map(([a, b]) => (a && b ? 5 : 2.5))), { n: `t${i}`, role: P }));
    },
    fx: { t: 'keys', on: [['t0'], ['t1'], ['t2'], ['t3']], by: true, stagger: 70, o: [12, 12], s: [0.86, 1.03] }
  },
  filter: {
    label: '节点过滤', key: 'square', fit: 'x', nudge: [0, 1],
    plan: '主体：三条逐行变短的横线，行距 8，上宽下窄',
    weights: { [P]: 1 },
    draw(g) { return [[5, 2, 22], [13, 5, 19], [21, 8, 16]].map(([y, a, b], i) => line(g.span(a, y, b, y), { n: `l${i}`, role: P })); },
    fx: { t: 'keys', on: ['l0', 'l1', 'l2'], by: true, o: [12, 13], sx: [0.6], stagger: 80, ms: 240 }
  },
  split: {
    label: '分流规则', key: 'square', light: [], nudge: [0, 1.5],
    plan: '主体：分向左上、右上的两支箭头（头部用短的一种）；辅助：下方主干短线',
    weights: { [P]: 0.85, [S]: 0.15 },
    draw(g) {
      const { h } = g, dx = 9, ty = 5, fy = ty + dx;
      return [
        line(g.seg(12, 23 - h, 12, fy), { n: 'stem', role: S }),
        line(arrow(g, [12, fy], [12 - dx, ty], 4.5), { n: 'left', role: P }),
        line(arrow(g, [12, fy], [12 + dx, ty], 4.5), { n: 'right', role: P })
      ];
    },
    allow: { keyline: '两支箭头按 45° 张开，整体按光学中心下移' },
    fx: { t: 'draw', on: ['stem', ['left', 'right']] }
  },
  globe: {
    label: 'DNS / 网络', key: 'circle', light: ['west', 'east', 'equator', 'back'],
    plan: '主体：球面圆；辅助：两条经线；细节：赤道',
    weights: { [P]: 0.44, [S]: 0.38, [D]: 0.18 },
    draw(g, ctx) {
      const { h, s } = g, R = ctx?.variant === 'fill' ? 11 - 1.5 * s : 11 - h, W = 4.95 * Math.sqrt(R / (11 - h));
      const half = (lon) => { const w = n(Math.abs(W * Math.sin(lon * DEG) / Math.sin(GLOBE_LON * DEG))); return `M12 ${n(12 - R)}A${w} ${n(R)} 0 0 ${lon > 0 ? 1 : 0} 12 ${n(12 + R)}`; };
      return [
        shell(g.ring(12, 12, 11), { n: 'ring', role: P }),
        line(half(-GLOBE_LON), { n: 'west', role: S, on: 'ring', part: 'meridian' }),
        line(half(GLOBE_LON), { n: 'east', role: S, on: 'ring', part: 'meridian' }),
        line(g.seg(1.25 + h, 12, 22.75 - h, 12), { n: 'equator', role: D, on: 'ring', ends: 'in' }),
        line(half(-3 * GLOBE_LON), { n: 'back', role: S, on: 'ring', part: 'meridian', ghost: true })
      ];
    },
    fx: { t: 'turn', on: ['west', 'east', 'back'], at: [-30.51, 30.51, -91.53], step: 61.02, ms: 900, o: [12, 12], edge: [66, 90], fill: { edge: [38, 54] } },
    allow: { poke: '经线转到球的边缘时与赤道端点重合，是转动的一部分' }
  },
  sliders: {
    label: '高级选项', key: 'square',
    plan: '主体：两个滑钮；辅助：两条滑轨（被滑钮切开）',
    weights: { [P]: 0.7, [S]: 0.3 },
    draw(g, ctx) {
      const x = ctx?.variant === 'fill' ? Math.max(16.5, 18.05 - g.g) : 16.5;
      return [
        line(g.span(2, 6, 22, 6), { n: 't1', role: S }),
        line(g.span(2, 18, 22, 18), { n: 't2', role: S }),
        shell(g.ring(x, 6, 4), { n: 'k1', role: P, occ: true }),
        shell(g.ring(24 - x, 18, 4), { n: 'k2', role: P, occ: true })
      ];
    },
    fx: [{ t: 'keys', on: ['k1'], x: [-8.6, -8.6, 0] }, { t: 'keys', on: ['k2'], x: [8.6, 8.6, 0] }]
  },
  code: {
    label: '正则重命名', key: 'landscape', fit: 'x', light: [],
    plan: '主体：左右尖括号与中间斜杠组成的一组字符',
    weights: { [P]: 1 },
    draw(g) {
      const { h } = g;
      return [
        line(g.pl([[7, 6], [1 + h, 12], [7, 18]]), { n: 'left', role: P }),
        line(g.seg(13, 3, 11, 21), { n: 'slash', role: P }),
        line(g.pl([[17, 6], [23 - h, 12], [17, 18]]), { n: 'right', role: P })
      ];
    },
    fx: { t: 'draw', on: ['left', 'slash', 'right'], stagger: 120 }
  },
  'file-text': {
    label: '配置模板', key: 'portrait',
    plan: '主体：圆角纸页；细节：三行字（末行短，留足中宫）',
    weights: { [P]: 0.72, [D]: 0.28 },
    draw(g, ctx) {
      const { s, h } = g, a = 3 + s + 2 + h, b = 21 - s - 2 - h, sp = ctx?.variant === 'fill' ? Math.max(4, 2 * s) : 4;
      return [
        shell(g.box(3, 1, 18, 22, 4.25), { n: 'page', role: P }),
        line(g.seg(a, 12 - sp, b, 12 - sp), { n: 'l1', role: D, on: 'page' }),
        line(g.seg(a, 12, b, 12), { n: 'l2', role: D, on: 'page' }),
        line(g.seg(a, 12 + sp, a + (b - a) * 0.55, 12 + sp), { n: 'l3', role: D, on: 'page' })
      ];
    },
    fx: { t: 'draw', on: ['l1', 'l2', 'l3'] }
  },
  key: {
    label: '专属口令', key: 'live', light: [],
    plan: '主体：整把钥匙一个闭合轮廓（圆形柄在右上，45° 宽钥匙杆伸向左下，带两级齿）；细节：柄上的挂孔（实心点）',
    weights: { [P]: 0.92, [D]: 0.08 },
    draw(g) {
      const { h } = g, R = 7.6, r = R - h, c = [23 - R, 1 + R], k = Math.SQRT1_2, up = 4 - h, lo = 3.5 - h;
      const meet = (w, sg) => { const q = Math.sqrt(r * r - w * w); return [c[0] - q * k + sg * w * k, c[1] + q * k + sg * w * k]; };
      const a = meet(up, -1), b = meet(lo, 1), x = 1 + h, y = 23 - h, y2 = 17 - h;
      const pts = [a, [x, a[0] + a[1] - x, g.arcOf(1.5)], [x, y, g.arcOf(1)], [7 - h, y, g.arcOf(0.5)], [7 - h, 20 - h], [10 - h, 20 - h, g.arcOf(0.5)], [10 - h, y2], [b[0] + b[1] - y2, y2], b];
      return [shell(g.bent(pts) + `A${n(r)} ${n(r)} 0 1 0 ${g.pt(...a)}Z`, { n: 'bow', role: P }), solid(g.dot(16.4, 7.6, 1.1 - (g.s - 2) * 0.5), { n: 'hole', role: D, on: 'bow' })];
    },
    fx: { t: 'keys', on: 'all', x: [-0.8, 0], y: [0.8, 0], ms: 360 },
    allow: { optical: '柄重杆轻，外形已顶满画布' }
  },
  folder: {
    label: '口令空间', key: 'landscape',
    plan: '主体：带标签的文件夹轮廓；细节：前片横线',
    weights: { [P]: 0.85, [D]: 0.15 },
    draw(g) {
      const { h, s } = g, t = 2 + h, b = 5 + h, y = b + s + counterOf(s);
      return [
        shell(g.polygon([[1 + h, t], [8.9, t], [11.3, b], [23 - h, b], [23 - h, 22 - h], [1 + h, 22 - h]], [2.2 - h * 0.5, 1.5, 1, 3.75 - h, 4.25 - h, 4.25 - h]), { n: 'folder', role: P }),
        line(g.seg(1 + s + 3.75, y, 23 - s - 3.75, y), { n: 'front', role: D, only: 'outline' })
      ];
    },
    allow: { keyline: '文件夹比横向参考线高 2，不显扁' },
    fx: [{ t: 'keys', on: ['front'], o: [12, 21], gy: [0.5], ms: 300 }, { t: 'bounce', on: 'all', o: [12, 22], amp: 0.5 }]
  },
  'shield-check': {
    label: '权限治理', key: 'portrait',
    plan: '主体：盾牌里的对勾（说明状态，层级最高）；辅助：盾牌外轮廓',
    weights: { [P]: 0.2, [S]: 0.8 },
    draw(g) {
      const k = 1 - 0.4 * (g.s - 2), Pt = ([x, y]) => [12 + (x - 12) * k, 11.5 + (y - 11.5) * k];
      return [shell(shieldPath(g), { n: 'shield', role: S }), line(g.pl([[8.4, 11.6], [10.9, 14.1], [15.6, 9.4]].map(Pt)), { n: 'check', role: P, on: 'shield' })];
    },
    fx: { t: 'draw', on: ['check'] }
  },
  lock: {
    label: '登录 / 密码', key: 'portrait', anchor: 'base',
    plan: '主体：锁体；辅助：锁梁；细节：锁孔短槽',
    weights: { [P]: 0.65, [S]: 0.28, [D]: 0.07 },
    draw(g) {
      const { h } = g, by = 8;
      return [
        line(arch(7 + h, 17 - h, 1 + h, by + h), { n: 'shackle', role: S }),
        shell(g.box(3, by, 18, 15, 4.25), { n: 'body', role: P }),
        line(g.seg(12, 13.6 + (g.s - 1.75) * 1.2, 12, 17.4 - (g.s - 1.75) * 0.9), { n: 'hole', role: D, on: 'body' })
      ];
    },
    fx: { t: 'keys', on: ['shackle'], o: [16, 9], r: [12, 0], ms: 300 }
  },
  settings: {
    label: '运行配置', key: 'circle',
    plan: '主体：八齿齿轮；细节：中心孔',
    weights: { [P]: 0.84, [D]: 0.16 },
    draw(g) { return [shell(gear(g), { n: 'gear', role: P }), shell(g.ring(12, 12, 4 - (g.s - 1.75) * 0.5), { n: 'hole', role: D, on: 'gear' })]; },
    fx: { t: 'rotate', on: 'all', deg: 90 }
  },
  terminal: {
    label: '运行日志', key: 'landscape',
    plan: '主体：终端窗口；细节：提示符与光标横线',
    weights: { [P]: 0.76, [D]: 0.24 },
    draw(g, ctx) {
      const { s, h } = g, c = counterOf(s), L = 4 - 2 * Math.max(0, s - 2), xa = 1 + s + c + h, e = ctx?.variant === 'fill' ? Math.max(0, (Math.sqrt(Math.max(0, 4 * s * s - 9)) - 2.5) / 2) : 0;
      return [
        shell(g.box(1, 3, 22, 18, 4.25), { n: 'window', role: P }),
        line(g.pl([[xa - e, 12 - L], [xa + L - e, 12], [xa - e, 12 + L]]), { n: 'prompt', role: D, on: 'window' }),
        line(g.seg(xa + L + 2.5 + e, 12 + L, 23 - s - c - h, 12 + L), { n: 'cursor', role: D, on: 'window' })
      ];
    },
    fx: { t: 'keys', on: ['cursor'], a: [0, 1, 0, 1], ms: 720 }
  },
  'chart-bar': {
    label: '运行概览', key: 'square', anchor: 'base', light: ['b0', 'b1', 'b2'],
    plan: '主体：三根高度不同的柱子（平头，数值为顶）；辅助：底部横轴',
    weights: { [P]: 0.62, [S]: 0.38 },
    draw(g) {
      const foot = 22 - g.s - 2;
      return [
        line(g.span(2, 22 - g.h, 22, 22 - g.h), { n: 'axis', role: S }),
        line(g.seg(6, foot, 6, 2), { n: 'b0', role: P, cap: 'butt', part: 'bars' }),
        line(g.seg(12, foot, 12, 9), { n: 'b1', role: P, cap: 'butt', part: 'bars' }),
        line(g.seg(18, foot, 18, 5), { n: 'b2', role: P, cap: 'butt', part: 'bars' })
      ];
    },
    fx: { t: 'keys', on: ['b0', 'b1', 'b2'], by: true, sy: [0.7, 1], o: [12, 18], stagger: 80, ms: 320 }
  },
  clock: {
    label: '缓存 / 有效期', key: 'circle',
    plan: '主体：表盘圆环；细节：分针与时针',
    weights: { [P]: 0.82, [D]: 0.18 },
    draw(g) {
      return [
        shell(g.ring(12, 12, 11), { n: 'face', role: P }),
        line(g.seg(12, 12, 12, 1.25 + g.s + 2 + g.h), { n: 'min', role: D, on: 'face' }),
        line(g.seg(12, 12, 16.5, 12), { n: 'hour', role: D, on: 'face' })
      ];
    },
    fx: { t: 'rotate', on: ['min'], deg: 360, o: [12, 12] }
  },
  info: {
    label: '提示信息', key: 'circle',
    plan: '主体：信息符号 i（点和竖）；辅助：外圈',
    weights: { [P]: 0.18, [S]: 0.82 },
    draw(g, ctx) {
      const d = g.s - 2, k = 1 - d * 0.27, r = g.dr * k, top = 11.25 + d * 1.5 - g.h;
      const cy = ctx?.variant === 'fill' ? Math.min(7 + d * 1.5, top - g.s - r) : 7 + d * 1.5;
      return [
        shell(g.ring(12, 12, 11), { n: 'ring', role: S }),
        solid(g.dot(12, cy, k), { n: 'dot', role: P, on: 'ring' }),
        line(g.seg(12, 11.25 + d * 1.5, 12, 17.75 - d), { n: 'stem', role: P, on: 'ring' })
      ];
    },
    fx: { t: 'bounce', on: ['dot', 'stem'], by: true, amp: 1.1, o: [12, 17.75] }
  },
  save: {
    label: '保存方案', key: 'square', ends: 'out',
    plan: '主体：右上角切角的软盘外轮廓；细节：上方滑盖和下方标签',
    weights: { [P]: 0.6, [D]: 0.4 },
    draw(g, ctx) {
      const { h } = g, xr = ctx?.variant === 'fill' ? 15 - Math.max(0, g.s - 2) * 1.6 : 15;
      return [
        shell(g.polygon([[2 + h, 2 + h], [17, 2 + h], [22 - h, 7], [22 - h, 22 - h], [2 + h, 22 - h]], [4.5 - h, 1.25, 1.25, 4.5 - h, 4.5 - h]), { n: 'disk', role: P }),
        line(g.bent([[7, 2 + h], [7, 8, g.arcOf(1)], [xr, 8, g.arcOf(1)], [xr, 2 + h]]), { n: 'shutter', role: D, on: 'disk' }),
        line(g.bent([[7, 22 - h], [7, 14, g.arcOf(1)], [17, 14, g.arcOf(1)], [17, 22 - h]]), { n: 'label', role: D, on: 'disk' })
      ];
    },
    fx: { t: 'keys', on: ['shutter'], x: [-1.25], ms: 300 }
  },
  trash: {
    label: '删除 / 清理', key: 'portrait',
    plan: '主体：垃圾桶身；辅助：桶盖与提手；细节：两条竖纹',
    weights: { [P]: 0.48, [S]: 0.34, [D]: 0.18 },
    draw(g, ctx) {
      const { h, s } = g, L = 5, yt = L + s + 2, x0 = 4 + h, x1 = 20 - h, rx0 = 2 - (s - 2) * 0.15, rx = ctx?.variant === 'fill' ? Math.max(rx0, s) : rx0, yb = 23 - h, c = 3.5 - h, r0 = yt + s + 1, r1 = yb - s - 2;
      return [
        line(cup(x0, yt, x1, yb, c), { n: 'can', role: P, only: 'outline' }),
        shell(g.polygon([[x0, yt], [x1, yt], [x1, yb], [x0, yb]], [0, 0, g.arcOf(c), g.arcOf(c)]), { n: 'can', role: P, only: 'fill' }),
        line(g.seg(12 - rx, r0, 12 - rx, r1), { n: 'r1', role: D, on: 'can' }),
        line(g.seg(12 + rx, r0, 12 + rx, r1), { n: 'r2', role: D, on: 'can' }),
        line(g.bent([[9, L], [9, 1 + h, g.arcOf(1)], [15, 1 + h, g.arcOf(1)], [15, L]]) + g.span(3, L, 21, L), { n: 'lid', role: S })
      ];
    },
    fx: { t: 'keys', on: ['lid'], o: [20.5, 5.1], y: [-1.6, -1.3], r: [-12, -10] }
  }
};
