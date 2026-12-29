package agent

import (
	"encoding/base64"
	"testing"

	"tier2-support/internal/branding"
)

func TestRenderLogoBGRA(t *testing.T) {
	pixels, w, h, err := renderLogoBGRA(160, 64, 255, 255, 255)
	if err != nil {
		t.Fatalf("renderLogoBGRA failed: %v", err)
	}
	if w <= 0 || w > 160 || h <= 0 || h > 64 {
		t.Fatalf("unexpected dimensions %dx%d (want within 160x64)", w, h)
	}
	if len(pixels) != w*h*4 {
		t.Fatalf("unexpected pixel buffer len %d, want %d", len(pixels), w*h*4)
	}

	nonWhite := 0
	for i := 0; i < len(pixels); i += 4 {
		if pixels[i] != 255 || pixels[i+1] != 255 || pixels[i+2] != 255 {
			nonWhite++
		}
		if pixels[i+3] != 0xFF {
			t.Fatalf("expected opaque BGRA alpha 0xFF at byte %d, got %d", i+3, pixels[i+3])
		}
	}
	if nonWhite == 0 {
		t.Fatal("expected non-background logo pixels after compositing")
	}
}

func TestRenderLogoBGRAFromBase64(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString(branding.DefaultLogoPNG())
	pixels, w, h, err := renderLogoBGRAFromBase64(b64, 120, 48, 30, 58, 82)
	if err != nil || w <= 0 || h <= 0 || len(pixels) != w*h*4 {
		t.Fatalf("renderLogoBGRAFromBase64 valid failed: %dx%d len=%d err=%v", w, h, len(pixels), err)
	}

	// Solid #FF0000 2x2 lossless VP8L WebP fixture.
	redWebP := []byte{
		'R', 'I', 'F', 'F', 0x1a, 0x00, 0x00, 0x00, 'W', 'E', 'B', 'P',
		'V', 'P', '8', 'L', 0x0d, 0x00, 0x00, 0x00, 0x2f, 0x01, 0x40, 0x00,
		0x10, 0x28, 0x40, 0xff, 0x0b, 0xd0, 0xff, 0x02, 0x00, 0x00,
	}
	webpB64 := base64.StdEncoding.EncodeToString(redWebP)
	wpPixels, wpW, wpH, err := renderLogoBGRAFromBase64(webpB64, 120, 48, 255, 255, 255)
	if err != nil || wpW <= 0 || wpH <= 0 || len(wpPixels) != wpW*wpH*4 {
		t.Fatalf("renderLogoBGRAFromBase64 WebP failed: %dx%d len=%d err=%v", wpW, wpH, len(wpPixels), err)
	}
	redFound := false
	for i := 0; i < len(wpPixels); i += 4 {
		if wpPixels[i+3] != 0xFF {
			t.Fatalf("expected opaque WebP BGRA alpha 0xFF at byte %d, got %d", i+3, wpPixels[i+3])
		}
		if wpPixels[i+2] > 200 && wpPixels[i+1] < 50 && wpPixels[i] < 50 {
			redFound = true
		}
	}
	if !redFound {
		t.Fatal("expected pure red pixels decoded from WebP fixture (looks like fallback ran instead)")
	}

	// Invalid base64 falls back to embedded default logo without failing.
	fbPixels, fbW, fbH, err := renderLogoBGRAFromBase64("!!!not-valid-b64!!!", 120, 48, 255, 255, 255)
	if err != nil || fbW <= 0 || fbH <= 0 || len(fbPixels) != fbW*fbH*4 {
		t.Fatalf("renderLogoBGRAFromBase64 fallback failed: %dx%d len=%d err=%v", fbW, fbH, len(fbPixels), err)
	}
}
