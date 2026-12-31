// A QR code from rows of "0" and "1" (codes.py). As an element, because the page allows no images from elsewhere.
const SVG = "http://www.w3.org/2000/svg", QUIET_ZONE = 4; // squares around it that must stay light (ISO/IEC 18004)
export function qr(rows, label) {
  const size = rows.length + 2 * QUIET_ZONE, picture = document.createElementNS(SVG, "svg"), dots = document.createElementNS(SVG, "path");
  for (const [name, value] of Object.entries({ viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": label, class: "qr", "shape-rendering": "crispEdges" })) picture.setAttribute(name, value);
  dots.setAttribute("d", rows.flatMap((row, y) => [...row].flatMap((dot, x) => (dot === "1" ? [`M${x + QUIET_ZONE} ${y + QUIET_ZONE}h1v1h-1z`] : []))).join(""));
  picture.append(dots);
  return picture;
}
