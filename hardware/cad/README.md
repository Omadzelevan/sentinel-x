# SENTINEL X enclosure deliverables

This is a parametric preliminary design for a 105 x 165 x 30 mm handheld enclosure.
All PCB mounting points are deliberately adjustable and must be finalised only after
the exact board, display, battery, PN532, CC1101, SD card and switch dimensions are known.

## Files

- `sentinel_x_enclosure.scad`: editable parametric CAD source
- `EXPORT.ps1`: exports all printable and assembly STL files
- `stl/`: individual STL files
- `DIMENSIONED_DRAWING.svg`: dimensioned front and side reference
- `ASSEMBLY.md`: assembly and screw guidance
- `BOM.md`: parts and fasteners
- `COMPONENT_CLEARANCES.md`: hardware integration checklist

## OpenSCAD parameters

Edit the values at the top of the `.scad` file:

- `body_w`, `body_h`, `body_d`
- `wall`
- `corner_r`
- `fit_clearance`
- `display_w`, `display_h`, `display_x`, `display_y`

## Export

PowerShell:

```powershell
Set-Location "<session-files>\cad"
.\EXPORT.ps1
```

## Print orientation

- Front shell: outside face down
- Rear shell: outside face down
- Mount frame: flat
- Display bezel: flat
- Button caps: stem and underside down for initial fit
- Battery cover: flat
- Expansion cover: flat
- Antenna support: flat
- Desk stand: flat on the base
