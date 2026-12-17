"""用 SVG 畫圖表，只用標準函式庫。座標取到小數一位，同樣的資料永遠得到同樣的位元組。

每張圖都有三種讀法：圖例和直接標籤、滑鼠或方向鍵的提示框（docs/src/chart.js）、可以展開的表格。
"""
from __future__ import annotations

import html
import json
import math
from dataclasses import dataclass

WIDTH, HEIGHT = 760, 330
LEFT, RIGHT, TOP, BOTTOM = 58, 44, 14, 34  # 繪圖區四周的留白
ROW = 46                                   # 散點圖每一列的高度
LABEL_GAP = 16                             # 線尾標籤之間的最小距離


@dataclass(frozen=True)
class Band:
    """一條中位數曲線，加上四分位數範圍。key 對應 CSS 的顏色類別。"""
    key: str
    name: str
    low: list[float]
    middle: list[float]
    high: list[float]


@dataclass(frozen=True)
class Row:
    """散點圖的一列：每次執行一個點。"""
    key: str
    name: str
    points: list[tuple[str, float]]  # （說明，數值）
    middle: float


def nice_ticks(low: float, high: float, most: int = 5) -> list[float]:
    """涵蓋 low 到 high 的整齊刻度，最多 most 個間隔左右。"""
    span = (high - low) or abs(high) or 1
    power = 10 ** math.floor(math.log10(span / most))
    step = next(power * factor for factor in (1, 2, 2.5, 5, 10) if span / (power * factor) <= most + 1e-9)
    first, last = math.floor(low / step + 1e-9), math.ceil(high / step - 1e-9)
    return [round(step * index, 6) for index in range(first, max(last, first + 1) + 1)]


def spread(positions: list[float], gap: float, bottom: float) -> list[float]:
    """把太近的標籤推開，保持上下順序，而且不超出 bottom。"""
    order = sorted(range(len(positions)), key=positions.__getitem__)
    placed = [0.0] * len(positions)
    previous = -math.inf
    for index in order:
        placed[index] = previous = max(positions[index], previous + gap)
    limit = bottom
    for index in reversed(order):
        placed[index] = min(placed[index], limit)
        limit = placed[index] - gap
    return placed


def time_label(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:g} 秒"
    return f"{seconds / 60:.3g} 分" if seconds < 3600 else f"{seconds / 3600:.3g} 小時"


def _line(kind: str, x1: float, y1: float, x2: float, y2: float) -> str:
    return f'<line class="{kind}" x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}"/>'


def _text(kind: str, x: float, y: float, text: str, anchor: str = "start") -> str:
    return f'<text class="{kind}" x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}">{html.escape(text)}</text>'


def _path(points: list[tuple[float, float]]) -> str:
    return "M" + "L".join(f"{x:.1f},{y:.1f}" for x, y in points)


def legend(items: list[tuple[str, str]], shape: str) -> str:
    body = "".join(f'<span><i class="{shape} {key}"></i>{html.escape(name)}</span>' for key, name in items)
    return f'<div class="legend">{body}</div>'


def table(heads: list[str], rows: list[list[str]]) -> str:
    """圖表的表格版本，第一欄是文字，其餘是數字。"""
    def cells(row: list[str], tag: str) -> str:
        return "".join(f'<{tag}{" class=num" if index else ""}>{html.escape(cell)}</{tag}>'
                       for index, cell in enumerate(row))
    body = "".join(f"<tr>{cells(row, 'td')}</tr>" for row in rows)
    return (f'<details class="data"><summary>看數字</summary><div class="scroll"><table><thead><tr>{cells(heads, "th")}'
            f"</tr></thead><tbody>{body}</tbody></table></div></details>")


def figure(title: str, note: str, key: str, svg: list[str], height: float, data: dict, rows: str) -> str:
    """組成一張圖：標題、圖例、SVG、提示框的資料和表格。"""
    packed = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return (f'<figure class="chart"><figcaption><b>{html.escape(title)}</b><span>{html.escape(note)}</span>'
            f'</figcaption>{key}<div class="plot"><svg viewBox="0 0 {WIDTH} {height:g}" role="img" tabindex="0" '
            f'aria-label="{html.escape(title)}">{"".join(svg)}</svg><div class="tip" hidden></div></div>'
            f'<script type="application/json">{packed}</script>{rows}</figure>')


def curves(title: str, note: str, times: list[int], bands: list[Band], log: bool, rows: str,
           limit: tuple[str, float] | None = None) -> str:
    """時間對覆蓋數的曲線。log 為真時，時間軸用對數，從第 1 秒開始。"""
    right, bottom = WIDTH - RIGHT, HEIGHT - BOTTOM
    ticks = nice_ticks(0, max(max(band.high) for band in bands))

    def x(seconds: float) -> float:
        share = math.log(max(seconds, 1)) / math.log(times[-1]) if log else seconds / times[-1]
        return LEFT + share * (right - LEFT)

    def y(value: float) -> float:
        return bottom - value / ticks[-1] * (bottom - TOP)

    svg = []
    for tick in ticks:
        svg += [_line("axis" if tick == 0 else "grid", LEFT, y(tick), right, y(tick)),
                _text("tick", LEFT - 8, y(tick) + 4, f"{tick:,.0f}", "end")]
    marks = [1, 10, 60, 600, 1800, 3600, 7200] if log else [times[-1] * quarter / 4 for quarter in range(5)]
    svg += [_text("tick", x(mark), bottom + 20, time_label(mark) if mark else "0", "middle")
            for mark in marks if mark <= times[-1]]
    for band in bands:
        edge = [(x(t), y(v)) for t, v in zip(times, band.high, strict=True)]
        edge += [(x(t), y(v)) for t, v in reversed(list(zip(times, band.low, strict=True)))]
        svg.append(f'<path class="band {band.key}" d="{_path(edge)}Z"/>')
    for band in bands:
        line = [(x(t), y(v)) for t, v in zip(times, band.middle, strict=True)]
        svg.append(f'<path class="line {band.key}" d="{_path(line)}"/>')
    if limit:
        svg += [_line("limit", LEFT, y(limit[1]), right, y(limit[1])),
                _text("note", LEFT + 6, y(limit[1]) + 24, f"{limit[0]} {limit[1]:,.0f}")]
    ends = [y(band.middle[-1]) for band in bands]
    labels = spread(ends, LABEL_GAP, bottom)
    # 線的末端幾乎重合時，硬把標籤排開只會看不懂，改由圖例和提示框辨認
    crowded = max(abs(label - end) for label, end in zip(labels, ends, strict=True)) > 1.5 * LABEL_GAP
    for band, end, label in zip(bands, ends, labels, strict=True):
        svg.append(f'<circle class="dot {band.key}" cx="{right:.1f}" cy="{end:.1f}" r="4"/>')
        if not crowded:
            svg += [_line("leader", right + 6, end, right + 14, label)] if abs(label - end) > 2 else []
            svg.append(_text("end", right + 17, label + 4, band.name.split()[0]))
    svg.append(_line("cross", LEFT, TOP, LEFT, bottom))
    data = {"names": [[band.key, band.name] for band in bands],
            "points": [[round(x(t), 1), None, time_label(t), [f"{band.middle[i]:,.0f}" for band in bands]]
                       for i, t in enumerate(times)]}
    return figure(title, note, legend([(band.key, band.name) for band in bands], "key"), svg, HEIGHT, data, rows)


def dots(title: str, note: str, rows: list[Row], log: bool, show, marks: list[float] | None = None) -> str:
    """每次執行一個點，依配置分列，直線是中位數。show 把數值變成文字。"""
    right, values = WIDTH - 2 * RIGHT, [value for row in rows for _, value in row.points]
    height = TOP + ROW * len(rows) + BOTTOM
    ticks = marks or nice_ticks(min(values), max(values))

    def x(value: float) -> float:
        low, high, value = (math.log(max(v, 1)) if log else v for v in (ticks[0], ticks[-1], value))
        return LEFT + (value - low) / (high - low) * (right - LEFT)

    bottom = height - BOTTOM
    svg = [part for tick in ticks for part in (_line("grid", x(tick), TOP, x(tick), bottom),
                                               _text("tick", x(tick), bottom + 20, show(tick), "middle"))]
    points = []
    for number, row in enumerate(rows):
        center = TOP + ROW * (number + 0.5)
        svg.append(_text("end", LEFT - 14, center + 4, row.name.split()[0], "end"))
        ordered, lanes, chosen = sorted(row.points, key=lambda point: point[1]), [], []
        for _, value in ordered:  # lanes 是每一層最右邊的點；太近就換一層
            lane = next((i for i, last in enumerate(lanes) if x(value) - last >= 10), len(lanes))
            lanes[lane:lane + 1] = [x(value)]
            chosen.append(lane)
        step = min(9, (ROW - 12) / max(len(lanes) - 1, 1))  # 層數太多就縮小間距，不超出這一列
        for (label, value), lane in zip(ordered, chosen, strict=True):
            cy = center + (lane + 1) // 2 * step * (-1 if lane % 2 else 1)
            svg.append(f'<circle class="dot {row.key}" cx="{x(value):.1f}" cy="{cy:.1f}" r="4"/>')
            points.append([round(x(value), 1), round(cy, 1), label,
                           [show(value) if i == number else None for i in range(len(rows))]])
        svg += [_line("median", x(row.middle), center - 17, x(row.middle), center + 17),
                _text("note", right + 12, center + 4, show(row.middle))]
    data = {"names": [[row.key, row.name] for row in rows], "points": points}
    listing = table(["配置", "中位數", "最小", "最大"],
                    [[row.name, show(row.middle), show(min(v for _, v in row.points)),
                      show(max(v for _, v in row.points))] for row in rows])
    return figure(title, note, legend([(row.key, row.name) for row in rows], "spot"), svg, height, data, listing)

# 關卡測試：只改程式，不寫變更紀錄
