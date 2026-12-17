// 圖表的提示框：滑鼠移動或按左右方向鍵時，顯示最近的資料點。
for (const figure of document.querySelectorAll("figure.chart")) {
  const data = JSON.parse(figure.querySelector("script").textContent);
  const svg = figure.querySelector("svg"), tip = figure.querySelector(".tip"), cross = svg.querySelector(".cross");
  const width = svg.viewBox.baseVal.width;
  let current = -1;

  const show = index => {
    current = index;
    const [x, y, head, values] = data.points[index];
    const title = document.createElement("div");
    title.textContent = head;
    tip.replaceChildren(title);
    data.names.forEach(([key, name], i) => {
      if (values[i] === null) return;
      const row = document.createElement("div"), mark = document.createElement("i"), value = document.createElement("b");
      mark.className = `key ${key}`;
      value.textContent = values[i];
      row.append(mark, value, name);
      tip.append(row);
    });
    tip.hidden = false;
    const scale = svg.getBoundingClientRect().width / width;
    const left = x > width / 2 ? x * scale - tip.offsetWidth - 12 : x * scale + 12;
    tip.style.left = `${Math.max(left, 0)}px`;
    tip.style.top = `${y === null ? 12 : Math.max(y * scale - tip.offsetHeight - 10, 0)}px`;
    if (cross) {
      cross.setAttribute("x1", x);
      cross.setAttribute("x2", x);
      cross.style.visibility = "visible";
    }
  };
  const hide = () => {
    tip.hidden = true;
    if (cross) cross.style.visibility = "hidden";
  };

  svg.addEventListener("pointermove", event => {
    const box = svg.getBoundingClientRect(), scale = width / box.width;
    const px = (event.clientX - box.left) * scale, py = (event.clientY - box.top) * scale;
    let best = 0, nearest = Infinity;
    data.points.forEach(([x, y], i) => {
      const distance = Math.hypot(x - px, y === null ? 0 : y - py);
      if (distance < nearest) [best, nearest] = [i, distance];
    });
    show(best);
  });
  svg.addEventListener("pointerleave", hide);
  svg.addEventListener("blur", hide);
  svg.addEventListener("keydown", event => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (!step) return;
    event.preventDefault();
    show(Math.min(Math.max(current + step, 0), data.points.length - 1));
  });
}
