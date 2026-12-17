// SENTINEL X parametric 3D-printable enclosure
// Preliminary geometry; PCB, display, battery, and module dimensions remain adjustable.

$fn = 48;

part = "assembly"; // assembly | front_shell | rear_shell | mount_frame | display_bezel
                   // button_caps | battery_cover | expansion_cover | antenna_support | desk_stand

body_w = 105;
body_h = 165;
body_d = 30;
wall = 2.4;
corner_r = 8;
fit_clearance = 0.25;

display_w = 82;
display_h = 58;
display_x = 0;
display_y = 48;

module rounded_prism(w, h, d, r) {
    linear_extrude(height=d, convexity=10)
        offset(r=r) square([w-2*r, h-2*r], center=true);
}

module rounded_ring(w, h, d, t, r) {
    difference() {
        rounded_prism(w, h, d, r);
        translate([0,0,-0.1])
            rounded_prism(w-2*t, h-2*t, d+0.2, max(0.5,r-t));
    }
}

module screw_hole(d=2.2, length=8) {
    cylinder(d=d, h=length, center=false);
}

module front_shell() {
    difference() {
        union() {
            // Strong external face plate
            translate([0,0,0]) rounded_prism(body_w, body_h, 2.8, corner_r);
            // Internal locating flange
            translate([0,0,2.8])
                rounded_ring(body_w-4, body_h-4, 7, wall, corner_r-2);

            // Reinforced rear screw bosses
            for (x=[-43,43], y=[-69,69])
                translate([x,y,2.8]) cylinder(d=8,h=7);
        }
        // Display opening
        translate([display_x,display_y,-0.1])
            rounded_prism(display_w, display_h, 12, 3);
        // Six navigation button openings
        for (p=[
            [0, -5], [0, -40], [-21, -22], [21, -22], [-21, -58], [21, -58]
        ])
            translate([p[0],p[1],-0.1]) cylinder(d=9,h=14);
        // LED windows
        for (x=[-22,0,22])
            translate([x,-76,-0.1]) cylinder(d=4,h=14);
        // IR receiver and LED
        translate([-43,-18,-0.1]) cylinder(d=5,h=14);
        translate([43,-18,-0.1]) cylinder(d=5,h=14);
        // Side USB-C access in the lower left
        translate([-54,-52,5]) cube([12,12,12], center=true);
        // Side power switch
        translate([-54,7,5]) cube([12,8,12], center=true);
        // Mount bosses
        for (x=[-43,43], y=[-69,69])
            translate([x,y,2.7]) screw_hole(2.2,10);
    }
}

module rear_shell() {
    difference() {
        union() {
            translate([0,0,0]) rounded_prism(body_w, body_h, 2.6, corner_r);
            translate([0,0,2.6])
                rounded_ring(body_w-4.5, body_h-4.5, 5.5, wall, corner_r-2);
            for (x=[-43,43], y=[-69,69])
                translate([x,y,2.4]) cylinder(d=8,h=5);
        }
        // Rear service window
        translate([0,4,-0.1]) rounded_prism(80,126,9,5);
        for (x=[-43,43], y=[-69,69])
            translate([x,y,2.2]) screw_hole(2.2,8);
        // Ventilation slots
        for (y=[-38,-30,-22,-14])
            translate([42,y,-0.1]) cube([12,2,9], center=true);
    }
}

module mount_frame() {
    difference() {
        union() {
            // Perimeter frame
            difference() {
                rounded_prism(95,155,3,5);
                translate([0,0,-0.1]) rounded_prism(89,149,4,3);
            }
            // ESP32-S3 mounting cross rails
            translate([0,5,1.5]) cube([84,8,3], center=true);
            translate([0,-35,1.5]) cube([84,8,3], center=true);
            // Lower battery / PN532 compartment rails
            translate([-34,-98/2,1.5]) cube([8,72,3], center=true);
            translate([34,-98/2,1.5]) cube([8,72,3], center=true);
            // Bosses use adjustable parametric centers
            for (x=[-39,39], y=[-67,67])
                translate([x,y,0]) cylinder(d=8,h=5);
            for (x=[-39,39], y=[-20,20])
                translate([x,y,0]) cylinder(d=7,h=5);
        }
        for (x=[-39,39], y=[-67,67])
            translate([x,y,-0.1]) screw_hole(2.2,7);
        for (x=[-39,39], y=[-20,20])
            translate([x,y,-0.1]) screw_hole(2.2,7);
        // Cable channel
        translate([0,-67,-0.1]) cube([12,45,5], center=true);
        translate([-38,27,-0.1]) cube([6,55,5], center=true);
    }
}

module display_bezel() {
    difference() {
        union() {
            translate([0,0,0]) rounded_prism(88,64,2.4,4);
            translate([0,0,2.4]) rounded_ring(88,64,4,2,4);
        }
        translate([0,0,-0.1]) rounded_prism(82,58,8,3);
        for (x=[-38,38], y=[-25,25])
            translate([x,y,-0.1]) screw_hole(1.8,7);
    }
}

module button_cap(label="") {
    difference() {
        union() {
            translate([0,0,1.2]) cylinder(d=10,h=2.4);
            translate([0,0,3.4]) cylinder(d=8.5,h=2.2);
        }
        translate([0,0,4.8]) cylinder(d=6.6,h=3);
    }
}

module button_caps() {
    labels=["UP","DOWN","LEFT","RIGHT","OK","BACK"];
    positions=[[-20,-13],[20,-13],[-20,0],[20,0],[-20,13],[20,13]];
    for(i=[0:5]) {
        translate([positions[i][0],positions[i][1],0]) button_cap(labels[i]);
    }
}

module battery_cover() {
    difference() {
        union() {
            translate([0,0,0]) rounded_prism(78,54,2.4,4);
            for (x=[-31,31], y=[-20,20])
                translate([x,y,2.2]) cylinder(d=6,h=2.5);
        }
        for (x=[-31,31], y=[-20,20])
            translate([x,y,-0.1]) screw_hole(2.2,6);
        translate([0,0,-0.1]) rounded_prism(68,44,5,3);
    }
}

module expansion_cover() {
    difference() {
        union() {
            rounded_prism(30,38,2.8,3);
            translate([0,0,2.8]) rounded_ring(26,34,3,1.8,2.5);
        }
        translate([0,0,-0.1]) rounded_prism(20,28,8,2);
        for (y=[-13,13]) translate([0,y,-0.1]) screw_hole(2.2,7);
    }
}

module antenna_support() {
    difference() {
        union() {
            rounded_prism(44,44,3,4);
            translate([0,-14,3]) cube([38,5,7], center=true);
        }
        translate([0,0,-0.1]) cylinder(d=32,h=8);
        for (x=[-18,18], y=[-18,18])
            translate([x,y,-0.1]) screw_hole(2.2,7);
    }
}

module desk_stand() {
    difference() {
        union() {
            translate([0,0,2]) rounded_prism(86,28,4,5);
            translate([-38,0,16]) rotate([18,0,0]) cube([10,26,32],center=true);
            translate([38,0,16]) rotate([18,0,0]) cube([10,26,32],center=true);
        }
        translate([0,0,-0.1]) rounded_prism(70,18,8,3);
    }
}

module exploded_assembly() {
    color([0.12,0.12,0.14]) translate([0,0,-12]) rear_shell();
    color([0.18,0.18,0.20]) translate([0,0,-4]) mount_frame();
    color([0.08,0.08,0.09]) translate([0,30,4]) battery_cover();
    color([0.55,0.70,0.72]) translate([0,0,12]) front_shell();
    color([0.06,0.08,0.09]) translate([0,48,16]) display_bezel();
    color([0.15,0.16,0.17]) translate([0,-22,18]) button_caps();
}

if (part=="front_shell") front_shell();
else if (part=="rear_shell") rear_shell();
else if (part=="mount_frame") mount_frame();
else if (part=="display_bezel") display_bezel();
else if (part=="button_caps") button_caps();
else if (part=="battery_cover") battery_cover();
else if (part=="expansion_cover") expansion_cover();
else if (part=="antenna_support") antenna_support();
else if (part=="desk_stand") desk_stand();
else if (part=="exploded") exploded_assembly();
else {
    color([0.12,0.12,0.14]) translate([0,0,-10]) rear_shell();
    color([0.18,0.18,0.20]) translate([0,0,-3]) mount_frame();
    color([0.55,0.70,0.72]) translate([0,0,0]) front_shell();
    color([0.06,0.08,0.09]) translate([0,48,5]) display_bezel();
    color([0.15,0.16,0.17]) translate([0,-22,5]) button_caps();
}
