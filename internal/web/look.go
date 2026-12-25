package web

import (
	"fmt"
	"math"
	"strconv"
)

// brandCSS sets the accent colour, and black or white for text on it, whichever reads better.
func brandCSS(accent string) string {
	luminance := 0.0
	for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
		v, _ := strconv.ParseUint(accent[1+2*i:3+2*i], 16, 8) // checked by config
		c := float64(v) / 255
		if c <= 0.04045 {
			c /= 12.92
		} else {
			c = math.Pow((c+0.055)/1.055, 2.4)
		}
		luminance += weight * c
	}
	on := "#ffffff"
	if luminance > 0.179 {
		on = "#0b1220"
	}
	return fmt.Sprintf(":root { --accent: %s; --on-accent: %s }\n", accent, on)
}
