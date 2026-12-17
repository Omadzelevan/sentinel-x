"""Generate the small SENTINEL X Windows icon from simple vector-like shapes."""

from pathlib import Path

from PIL import Image, ImageDraw


def render(size: int) -> Image.Image:
    scale = size / 512
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def points(items: list[tuple[int, int]]) -> list[tuple[int, int]]:
        return [(round(x * scale), round(y * scale)) for x, y in items]

    def width(value: int) -> int:
        return max(1, round(value * scale))

    draw.rounded_rectangle(
        (round(24 * scale), round(24 * scale), round(488 * scale), round(488 * scale)),
        radius=round(104 * scale),
        fill="#0B1220",
    )
    shield = points([(256, 62), (410, 120), (391, 292), (256, 442), (121, 292), (102, 120)])
    draw.line(shield + [shield[0]], fill="#37D5F2", width=width(20), joint="curve")
    draw.line(points([(174, 172), (338, 336)]), fill="#EAF7FF", width=width(31))
    draw.line(points([(338, 172), (174, 336)]), fill="#EAF7FF", width=width(31))
    center = round(256 * scale)
    radius = width(12)
    draw.ellipse((center - radius, center - radius, center + radius, center + radius), fill="#37D5F2")
    return image


def main() -> None:
    target = Path(__file__).parent / "assets" / "sentinel_x.ico"
    target.parent.mkdir(parents=True, exist_ok=True)
    sizes = (16, 24, 32, 48, 64, 128, 256)
    images = [render(size) for size in sizes]
    images[-1].save(target, format="ICO", sizes=[(size, size) for size in sizes], append_images=images[:-1])
    print(f"Generated {target}")


if __name__ == "__main__":
    main()
