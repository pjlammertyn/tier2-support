package agent

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"strings"

	_ "golang.org/x/image/webp"

	"tier2-support/internal/branding"
)

// renderLogoBGRA decodes the default logo, scales it smoothly to fit inside maxW x maxH
// while preserving aspect ratio, and composites it into a top-down 32-bit BGRA pixel buffer.
func renderLogoBGRA(maxW, maxH int, bgR, bgG, bgB uint8) ([]byte, int, int, error) {
	return renderLogoBGRAFromBase64("", maxW, maxH, bgR, bgG, bgB)
}

// renderLogoBGRAFromBase64 decodes an optional base64 PNG/JPEG/WebP logo (falling back to the default logo
// if empty or invalid), scales it smoothly, and composites onto (bgR, bgG, bgB).
func renderLogoBGRAFromBase64(b64 string, maxW, maxH int, bgR, bgG, bgB uint8) ([]byte, int, int, error) {
	if maxW <= 0 || maxH <= 0 {
		return nil, 0, 0, fmt.Errorf("invalid target dimensions %dx%d", maxW, maxH)
	}
	if clean := strings.TrimSpace(b64); clean != "" {
		if raw, err := base64.StdEncoding.DecodeString(clean); err == nil {
			if img, _, decErr := image.Decode(bytes.NewReader(raw)); decErr == nil {
				return scaleAndCompositeBGRA(img, maxW, maxH, bgR, bgG, bgB)
			}
		}
	}
	img, _, err := image.Decode(bytes.NewReader(branding.DefaultLogoPNG()))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("decoding embedded default logo: %w", err)
	}
	return scaleAndCompositeBGRA(img, maxW, maxH, bgR, bgG, bgB)
}

func scaleAndCompositeBGRA(img image.Image, maxW, maxH int, bgR, bgG, bgB uint8) ([]byte, int, int, error) {
	bounds := img.Bounds()
	srcW, srcH := bounds.Dx(), bounds.Dy()
	if srcW <= 0 || srcH <= 0 {
		return nil, 0, 0, fmt.Errorf("empty source image %dx%d", srcW, srcH)
	}

	dstW := maxW
	dstH := (srcH * maxW) / srcW
	if dstH > maxH {
		dstH = maxH
		dstW = (srcW * maxH) / srcH
	}
	if dstW < 1 {
		dstW = 1
	}
	if dstH < 1 {
		dstH = 1
	}

	pixels := make([]byte, dstW*dstH*4)
	for dy := 0; dy < dstH; dy++ {
		sy0 := float64(dy) * float64(srcH) / float64(dstH)
		sy1 := float64(dy+1) * float64(srcH) / float64(dstH)
		for dx := 0; dx < dstW; dx++ {
			sx0 := float64(dx) * float64(srcW) / float64(dstW)
			sx1 := float64(dx+1) * float64(srcW) / float64(dstW)

			r, g, b := samplePremulBox(img, bounds, sx0, sy0, sx1, sy1, bgR, bgG, bgB)
			off := (dy*dstW + dx) * 4
			pixels[off+0] = b
			pixels[off+1] = g
			pixels[off+2] = r
			pixels[off+3] = 0xFF
		}
	}
	return pixels, dstW, dstH, nil
}

// samplePremulBox supersamples subpixel box (sx0..sx1, sy0..sy1) using bilinear interpolation
// on premultiplied RGBA values and composites cleanly onto the opaque background color.
func samplePremulBox(img image.Image, bounds image.Rectangle, sx0, sy0, sx1, sy1 float64, bgR, bgG, bgB uint8) (uint8, uint8, uint8) {
	const samples = 2
	var sumR, sumG, sumB, sumA float64
	for iy := 0; iy < samples; iy++ {
		fy := sy0 + (sy1-sy0)*(float64(iy)+0.5)/float64(samples) - 0.5
		for ix := 0; ix < samples; ix++ {
			fx := sx0 + (sx1-sx0)*(float64(ix)+0.5)/float64(samples) - 0.5
			pr, pg, pb, pa := sampleBilinear(img, bounds, fx, fy)
			sumR += pr
			sumG += pg
			sumB += pb
			sumA += pa
		}
	}
	n := float64(samples * samples)
	sr := sumR / n
	sg := sumG / n
	sb := sumB / n
	sa := sumA / n

	invA := 1.0 - sa/65535.0
	outR := (sr*255.0)/65535.0 + float64(bgR)*invA
	outG := (sg*255.0)/65535.0 + float64(bgG)*invA
	outB := (sb*255.0)/65535.0 + float64(bgB)*invA
	return clampByte(outR), clampByte(outG), clampByte(outB)
}

func sampleBilinear(img image.Image, bounds image.Rectangle, fx, fy float64) (float64, float64, float64, float64) {
	maxX := bounds.Dx() - 1
	maxY := bounds.Dy() - 1
	if fx < 0 {
		fx = 0
	} else if fx > float64(maxX) {
		fx = float64(maxX)
	}
	if fy < 0 {
		fy = 0
	} else if fy > float64(maxY) {
		fy = float64(maxY)
	}

	x0 := int(fx)
	y0 := int(fy)
	x1 := x0 + 1
	y1 := y0 + 1
	if x1 > maxX {
		x1 = maxX
	}
	if y1 > maxY {
		y1 = maxY
	}
	wx := fx - float64(x0)
	wy := fy - float64(y0)

	r00, g00, b00, a00 := img.At(bounds.Min.X+x0, bounds.Min.Y+y0).RGBA()
	r10, g10, b10, a10 := img.At(bounds.Min.X+x1, bounds.Min.Y+y0).RGBA()
	r01, g01, b01, a01 := img.At(bounds.Min.X+x0, bounds.Min.Y+y1).RGBA()
	r11, g11, b11, a11 := img.At(bounds.Min.X+x1, bounds.Min.Y+y1).RGBA()

	w00 := (1 - wx) * (1 - wy)
	w10 := wx * (1 - wy)
	w01 := (1 - wx) * wy
	w11 := wx * wy

	r := float64(r00)*w00 + float64(r10)*w10 + float64(r01)*w01 + float64(r11)*w11
	g := float64(g00)*w00 + float64(g10)*w10 + float64(g01)*w01 + float64(g11)*w11
	b := float64(b00)*w00 + float64(b10)*w10 + float64(b01)*w01 + float64(b11)*w11
	a := float64(a00)*w00 + float64(a10)*w10 + float64(a01)*w01 + float64(a11)*w11
	return r, g, b, a
}

func clampByte(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(v + 0.5)
}
