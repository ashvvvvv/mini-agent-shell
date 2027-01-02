package core

import (
	"encoding/base64"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
)

func protoVarint(fieldNum uint64, val uint64) []byte {
	var out []byte
	out = binary.AppendUvarint(out, fieldNum<<3)
	out = binary.AppendUvarint(out, val)
	return out
}

func protoBytesField(fieldNum uint64, payload []byte) []byte {
	var out []byte
	out = binary.AppendUvarint(out, (fieldNum<<3)|2)
	out = binary.AppendUvarint(out, uint64(len(payload)))
	out = append(out, payload...)
	return out
}

func TestParseMieruTrafficPatternKnownVectors(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want map[string]any
	}{
		{
			name: "empty",
			raw:  "   ",
			want: nil,
		},
		{
			name: "legacy_normal_sentinel",
			raw:  "normal",
			want: nil,
		},
		{
			name: "legacy_normal_uppercase",
			raw:  " NORMAL ",
			want: nil,
		},
		{
			name: "low_entropy_32",
			raw:  "MgIIAQ==",
			want: map[string]any{
				"lowEntropy": map[string]any{
					"mode": "LOW_ENTROPY_MODE_32",
				},
			},
		},
		{
			name: "low_entropy_40",
			raw:  "MgIIAg==",
			want: map[string]any{
				"lowEntropy": map[string]any{
					"mode": "LOW_ENTROPY_MODE_40",
				},
			},
		},
		{
			name: "low_entropy_48",
			raw:  "MgIIAw==",
			want: map[string]any{
				"lowEntropy": map[string]any{
					"mode": "LOW_ENTROPY_MODE_48",
				},
			},
		},
		{
			name: "low_entropy_56",
			raw:  "MgIIBA==",
			want: map[string]any{
				"lowEntropy": map[string]any{
					"mode": "LOW_ENTROPY_MODE_56",
				},
			},
		},
		{
			name: "low_entropy_40_rotate_right_7",
			raw:  "MgQIAhAH",
			want: map[string]any{
				"lowEntropy": map[string]any{
					"mode":         "LOW_ENTROPY_MODE_40",
					"maskRotation": "LOW_ENTROPY_MASK_ROTATE_RIGHT_7",
				},
			},
		},
		{
			name: "low_entropy_48_no_rotation",
			raw:  "MgQIAxAA",
			want: map[string]any{
				"lowEntropy": map[string]any{
					"mode":         "LOW_ENTROPY_MODE_48",
					"maskRotation": "LOW_ENTROPY_MASK_NO_ROTATION",
				},
			},
		},
		{
			name: "padding_zero_presence_preserved",
			raw:  "KgQIABAA",
			want: map[string]any{
				"padding": map[string]any{
					"maxMiddlePaddingLen": 0,
					"maxEndPaddingLen":    0,
				},
			},
		},
		{
			name: "last_value_wins_mode_override",
			raw:  "MgIICTICCAI=",
			want: map[string]any{
				"lowEntropy": map[string]any{
					"mode": "LOW_ENTROPY_MODE_40",
				},
			},
		},
		{
			name: "last_value_wins_padding_override",
			raw:  "KgUIgAIIAA==",
			want: map[string]any{
				"padding": map[string]any{
					"maxMiddlePaddingLen": 0,
				},
			},
		},
		{
			name: "legacy_json_object",
			raw:  `{"seed": 42, "unlockAll": true}`,
			want: map[string]any{
				"seed":      float64(42),
				"unlockAll": true,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseMieruTrafficPattern(tc.raw)
			if err != nil {
				t.Fatalf("ParseMieruTrafficPattern(%q) unexpected error: %v", tc.raw, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseMieruTrafficPattern(%q)\n got: %#v\nwant: %#v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestDecodeMieruTrafficPatternAllV340FieldsAndMerging(t *testing.T) {
	var raw []byte
	negSeed := int32(-7)
	raw = append(raw, protoVarint(1, uint64(int64(negSeed)))...)
	raw = append(raw, protoVarint(2, 1)...)
	// tcpFragment split across two repeated submessages (v3.40.0 fields 1 & 2)
	raw = append(raw, protoBytesField(3, protoVarint(1, 1))...)
	raw = append(raw, protoBytesField(3, protoVarint(2, 25))...)
	// nonce with FIXED + two hex strings
	nc := append(protoVarint(1, 3), protoVarint(2, 1)...)
	nc = append(nc, protoVarint(3, 2)...)
	nc = append(nc, protoVarint(4, 8)...)
	nc = append(nc, protoBytesField(5, []byte("00010203"))...)
	nc = append(nc, protoBytesField(5, []byte("deadbeef"))...)
	raw = append(raw, protoBytesField(4, nc)...)
	// padding
	pad := append(protoVarint(1, 0), protoVarint(2, 64)...)
	raw = append(raw, protoBytesField(5, pad)...)
	// lowEntropy with MODE_56 + ROTATE_LEFT_15 (240)
	le := append(protoVarint(1, 4), protoVarint(2, 240)...)
	raw = append(raw, protoBytesField(6, le)...)

	b64 := base64.StdEncoding.EncodeToString(raw)
	got, err := DecodeMieruTrafficPatternBase64(b64)
	if err != nil {
		t.Fatalf("DecodeMieruTrafficPatternBase64(%q): %v", b64, err)
	}
	want := map[string]any{
		"seed":      -7,
		"unlockAll": true,
		"tcpFragment": map[string]any{
			"enable":     true,
			"maxSleepMs": 25,
		},
		"nonce": map[string]any{
			"type":                "NONCE_TYPE_FIXED",
			"applyToAllUDPPacket": true,
			"minLen":              2,
			"maxLen":              8,
			"customHexStrings":    []string{"00010203", "deadbeef"},
		},
		"padding": map[string]any{
			"maxMiddlePaddingLen": 0,
			"maxEndPaddingLen":    64,
		},
		"lowEntropy": map[string]any{
			"mode":         "LOW_ENTROPY_MODE_56",
			"maskRotation": "LOW_ENTROPY_MASK_ROTATE_LEFT_15",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

func TestParseMieruTrafficPatternRejectsInvalidInputs(t *testing.T) {
	badCases := []struct {
		name string
		raw  string
	}{
		{"invalid_base64", "not-base64!!!"},
		{"unpadded_base64", "MgIIAg"},
		{"embedded_newline_base64", "MgII\nAg=="},
		{"field_zero", "AAAA"},
		{"unknown_top_field", base64.StdEncoding.EncodeToString(protoVarint(7, 1))},
		{"bad_wire_type", base64.StdEncoding.EncodeToString(protoBytesField(1, []byte("x")))},
		{"unreleased_ascii_mode_5", "MgIIBQ=="},
		{"v341_only_tcp_fragment_target", "GgIYAQ=="},
		{"invalid_low_entropy_mode", base64.StdEncoding.EncodeToString(protoBytesField(6, protoVarint(1, 9)))},
		{"invalid_mask_rotation", base64.StdEncoding.EncodeToString(protoBytesField(6, protoVarint(2, 17)))},
		{"padding_over_255", base64.StdEncoding.EncodeToString(protoBytesField(5, protoVarint(1, 256)))},
		{"tcp_frag_sleep_over_100", base64.StdEncoding.EncodeToString(protoBytesField(3, protoVarint(2, 101)))},
		{"nonce_bad_hex", base64.StdEncoding.EncodeToString(protoBytesField(4, protoBytesField(5, []byte("zzzz"))))},
		{"nonce_hex_over_12_bytes", base64.StdEncoding.EncodeToString(protoBytesField(4, protoBytesField(5, []byte("00112233445566778899aabbcc"))))},
		{"nonce_min_gt_max", base64.StdEncoding.EncodeToString(protoBytesField(4, append(protoVarint(3, 8), protoVarint(4, 4)...)))},
		{"broken_json", `{"lowEntropy":`},
		{"json_invalid_enum", `{"lowEntropy":{"mode":"LOW_ENTROPY_MODE_ASCII"}}`},
		{"json_padding_scalar", `{"padding":0}`},
		{"json_padding_over_255", `{"padding":{"maxEndPaddingLen":256}}`},
		{"json_nonce_min_gt_max", `{"nonce":{"minLen":8,"maxLen":4}}`},
		{"json_unknown_field", `{"unknownField":true}`},
		{"json_unknown_field_null", `{"unknownField":null}`},
		{"json_unknown_nested_null", `{"padding":{"unknownKey":null}}`},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ParseMieruTrafficPattern(tc.raw); err == nil {
				t.Fatalf("expected error for %s (%q), got %#v", tc.name, tc.raw, got)
			}
		})
	}

	// Ensure invalid enum error does not echo untrusted raw input.
	if _, err := ParseMieruTrafficPattern(`{"lowEntropy":{"mode":"SECRET_ENUM_VALUE"}}`); err == nil || strings.Contains(err.Error(), "SECRET_ENUM_VALUE") {
		t.Fatalf("expected sanitized enum error without raw echo, got %v", err)
	}
}
