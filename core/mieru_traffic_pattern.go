package core

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxMieruTrafficPatternLen   = 4096
	maxMieruTrafficPatternDepth = 8

	mieruMaxPaddingLen         = 255
	mieruMaxNoncePatternLen    = 12
	mieruMaxTCPFragmentSleepMs = 100
)

// Baseline compatibility matches released enfein/mieru v3.40.0 (and v3.41.0 / Mihomo),
// avoiding unreleased or v3.41-only fields/enums that official v3.40.0 protojson
// rejects under DiscardUnknown=false.
var mieruNonceTypeNames = map[int32]string{
	0: "NONCE_TYPE_RANDOM",
	1: "NONCE_TYPE_PRINTABLE",
	2: "NONCE_TYPE_PRINTABLE_SUBSET",
	3: "NONCE_TYPE_FIXED",
}

var mieruNonceTypeByName = map[string]int32{
	"NONCE_TYPE_RANDOM":           0,
	"NONCE_TYPE_PRINTABLE":        1,
	"NONCE_TYPE_PRINTABLE_SUBSET": 2,
	"NONCE_TYPE_FIXED":            3,
}

var mieruLowEntropyModeNames = map[int32]string{
	0: "LOW_ENTROPY_MODE_OFF",
	1: "LOW_ENTROPY_MODE_32",
	2: "LOW_ENTROPY_MODE_40",
	3: "LOW_ENTROPY_MODE_48",
	4: "LOW_ENTROPY_MODE_56",
}

var mieruLowEntropyModeByName = map[string]int32{
	"LOW_ENTROPY_MODE_OFF": 0,
	"LOW_ENTROPY_MODE_32":  1,
	"LOW_ENTROPY_MODE_40":  2,
	"LOW_ENTROPY_MODE_48":  3,
	"LOW_ENTROPY_MODE_56":  4,
}

func mieruLowEntropyMaskRotationName(v int32) (string, bool) {
	if v == 0 {
		return "LOW_ENTROPY_MASK_NO_ROTATION", true
	}
	if v >= 1 && v <= 15 {
		return "LOW_ENTROPY_MASK_ROTATE_RIGHT_" + strconv.Itoa(int(v)), true
	}
	if v >= 16 && v <= 240 && v%16 == 0 {
		return "LOW_ENTROPY_MASK_ROTATE_LEFT_" + strconv.Itoa(int(v/16)), true
	}
	return "", false
}

func mieruLowEntropyMaskRotationFromName(name string) (int32, bool) {
	if name == "LOW_ENTROPY_MASK_NO_ROTATION" {
		return 0, true
	}
	if suf, ok := strings.CutPrefix(name, "LOW_ENTROPY_MASK_ROTATE_RIGHT_"); ok {
		n, err := strconv.Atoi(suf)
		if err == nil && n >= 1 && n <= 15 && strconv.Itoa(n) == suf {
			return int32(n), true
		}
		return 0, false
	}
	if suf, ok := strings.CutPrefix(name, "LOW_ENTROPY_MASK_ROTATE_LEFT_"); ok {
		n, err := strconv.Atoi(suf)
		if err == nil && n >= 1 && n <= 15 && strconv.Itoa(n) == suf {
			return int32(n * 16), true
		}
		return 0, false
	}
	return 0, false
}

// ParseMieruTrafficPattern converts a Mieru traffic_pattern configuration string
// into the protojson object expected by official `mita` and `mieru` JSON configs.
// It accepts:
//   - empty string or legacy Xboard sentinel "normal" -> (nil, nil)
//   - strict standard Base64-encoded appctlpb.TrafficPattern protobuf (v3.40.0 baseline)
//   - legacy JSON object string beginning with "{" (validated against v3.40.0 schema)
func ParseMieruTrafficPattern(raw string) (map[string]any, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "normal") {
		return nil, nil
	}
	if len(s) > maxMieruTrafficPatternLen {
		return nil, fmt.Errorf("traffic_pattern exceeds %d bytes", maxMieruTrafficPatternLen)
	}
	if strings.HasPrefix(s, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(s), &obj); err != nil {
			return nil, fmt.Errorf("parse JSON traffic_pattern: %w", err)
		}
		if obj == nil {
			return nil, fmt.Errorf("JSON traffic_pattern must be an object")
		}
		if err := checkJSONDepth(obj, 0); err != nil {
			return nil, err
		}
		if err := ValidateMieruTrafficPatternObject(obj); err != nil {
			return nil, err
		}
		return obj, nil
	}
	return DecodeMieruTrafficPatternBase64(s)
}

type decodedTrafficPattern struct {
	seed       *int32
	unlockAll  *bool
	tcpFrag    *decodedTCPFragment
	nonce      *decodedNoncePattern
	padding    *decodedPaddingPattern
	lowEntropy *decodedLowEntropyPattern
}

type decodedTCPFragment struct {
	enable     *bool
	maxSleepMs *int32
}

type decodedNoncePattern struct {
	typ                 *int32
	applyToAllUDPPacket *bool
	minLen              *int32
	maxLen              *int32
	customHexStrings    []string
}

type decodedPaddingPattern struct {
	maxMiddlePaddingLen *int32
	maxEndPaddingLen    *int32
}

type decodedLowEntropyPattern struct {
	mode         *int32
	maskRotation *int32
}

// DecodeMieruTrafficPatternBase64 decodes a strict standard Base64-encoded
// enfein/mieru v3.40.0 appctlpb.TrafficPattern wire message using protobuf
// last-value-wins merging before applying semantic validation.
func DecodeMieruTrafficPatternBase64(encoded string) (map[string]any, error) {
	s := strings.TrimSpace(encoded)
	if s == "" {
		return nil, nil
	}
	if len(s) > maxMieruTrafficPatternLen {
		return nil, fmt.Errorf("traffic_pattern exceeds %d bytes", maxMieruTrafficPatternLen)
	}
	if strings.ContainsAny(s, "\r\n") {
		return nil, fmt.Errorf("decode base64 traffic_pattern: unexpected newline")
	}
	wire, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode base64 traffic_pattern: %w", err)
	}

	// Pass 1: wire decoding with protobuf submessage merging and last-value-wins scalars.
	var tp decodedTrafficPattern
	for i := 0; i < len(wire); {
		fieldNum, wireType, n, err := readProtoTag(wire[i:])
		if err != nil {
			return nil, fmt.Errorf("TrafficPattern: %w", err)
		}
		i += n
		switch fieldNum {
		case 1: // optional int32 seed
			if wireType != 0 {
				return nil, fmt.Errorf("TrafficPattern.seed: invalid wire type %d", wireType)
			}
			v, m, err := readProtoInt32(wire[i:])
			if err != nil {
				return nil, fmt.Errorf("TrafficPattern.seed: %w", err)
			}
			i += m
			tp.seed = &v
		case 2: // optional bool unlockAll
			if wireType != 0 {
				return nil, fmt.Errorf("TrafficPattern.unlockAll: invalid wire type %d", wireType)
			}
			v, m, err := readProtoBool(wire[i:])
			if err != nil {
				return nil, fmt.Errorf("TrafficPattern.unlockAll: %w", err)
			}
			i += m
			tp.unlockAll = &v
		case 3: // optional TCPFragment tcpFragment
			if wireType != 2 {
				return nil, fmt.Errorf("TrafficPattern.tcpFragment: invalid wire type %d", wireType)
			}
			sub, m, err := readProtoBytes(wire[i:])
			if err != nil {
				return nil, fmt.Errorf("TrafficPattern.tcpFragment: %w", err)
			}
			i += m
			if tp.tcpFrag == nil {
				tp.tcpFrag = &decodedTCPFragment{}
			}
			if err := decodeMieruTCPFragmentWire(sub, tp.tcpFrag); err != nil {
				return nil, err
			}
		case 4: // optional NoncePattern nonce
			if wireType != 2 {
				return nil, fmt.Errorf("TrafficPattern.nonce: invalid wire type %d", wireType)
			}
			sub, m, err := readProtoBytes(wire[i:])
			if err != nil {
				return nil, fmt.Errorf("TrafficPattern.nonce: %w", err)
			}
			i += m
			if tp.nonce == nil {
				tp.nonce = &decodedNoncePattern{}
			}
			if err := decodeMieruNoncePatternWire(sub, tp.nonce); err != nil {
				return nil, err
			}
		case 5: // optional PaddingPattern padding
			if wireType != 2 {
				return nil, fmt.Errorf("TrafficPattern.padding: invalid wire type %d", wireType)
			}
			sub, m, err := readProtoBytes(wire[i:])
			if err != nil {
				return nil, fmt.Errorf("TrafficPattern.padding: %w", err)
			}
			i += m
			if tp.padding == nil {
				tp.padding = &decodedPaddingPattern{}
			}
			if err := decodeMieruPaddingPatternWire(sub, tp.padding); err != nil {
				return nil, err
			}
		case 6: // optional LowEntropyPattern lowEntropy
			if wireType != 2 {
				return nil, fmt.Errorf("TrafficPattern.lowEntropy: invalid wire type %d", wireType)
			}
			sub, m, err := readProtoBytes(wire[i:])
			if err != nil {
				return nil, fmt.Errorf("TrafficPattern.lowEntropy: %w", err)
			}
			i += m
			if tp.lowEntropy == nil {
				tp.lowEntropy = &decodedLowEntropyPattern{}
			}
			if err := decodeMieruLowEntropyPatternWire(sub, tp.lowEntropy); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("TrafficPattern: unsupported field %d", fieldNum)
		}
	}

	// Pass 2: validate final merged message and materialize protojson object.
	out := map[string]any{}
	if tp.seed != nil {
		out["seed"] = int(*tp.seed)
	}
	if tp.unlockAll != nil {
		out["unlockAll"] = *tp.unlockAll
	}
	if tp.tcpFrag != nil {
		m := map[string]any{}
		if tp.tcpFrag.enable != nil {
			m["enable"] = *tp.tcpFrag.enable
		}
		if tp.tcpFrag.maxSleepMs != nil {
			v := *tp.tcpFrag.maxSleepMs
			if v < 0 || v > mieruMaxTCPFragmentSleepMs {
				return nil, fmt.Errorf("TCPFragment maxSleepMs %d out of range [0, %d]", v, mieruMaxTCPFragmentSleepMs)
			}
			m["maxSleepMs"] = int(v)
		}
		out["tcpFragment"] = m
	}
	if tp.nonce != nil {
		m := map[string]any{}
		if tp.nonce.typ != nil {
			name, ok := mieruNonceTypeNames[*tp.nonce.typ]
			if !ok {
				return nil, fmt.Errorf("NoncePattern type %d is invalid", *tp.nonce.typ)
			}
			m["type"] = name
		}
		if tp.nonce.applyToAllUDPPacket != nil {
			m["applyToAllUDPPacket"] = *tp.nonce.applyToAllUDPPacket
		}
		if tp.nonce.minLen != nil {
			v := *tp.nonce.minLen
			if v < 0 || v > mieruMaxNoncePatternLen {
				return nil, fmt.Errorf("NoncePattern minLen %d out of range [0, %d]", v, mieruMaxNoncePatternLen)
			}
			m["minLen"] = int(v)
		}
		if tp.nonce.maxLen != nil {
			v := *tp.nonce.maxLen
			if v < 0 || v > mieruMaxNoncePatternLen {
				return nil, fmt.Errorf("NoncePattern maxLen %d out of range [0, %d]", v, mieruMaxNoncePatternLen)
			}
			m["maxLen"] = int(v)
		}
		if tp.nonce.minLen != nil && tp.nonce.maxLen != nil && *tp.nonce.minLen > *tp.nonce.maxLen {
			return nil, fmt.Errorf("NoncePattern minLen %d is greater than maxLen %d", *tp.nonce.minLen, *tp.nonce.maxLen)
		}
		if len(tp.nonce.customHexStrings) > 0 {
			for idx, hs := range tp.nonce.customHexStrings {
				decoded, err := hex.DecodeString(hs)
				if err != nil {
					return nil, fmt.Errorf("NoncePattern customHexStrings[%d] is not valid hex", idx)
				}
				if len(decoded) > mieruMaxNoncePatternLen {
					return nil, fmt.Errorf("NoncePattern customHexStrings[%d] exceeds %d bytes", idx, mieruMaxNoncePatternLen)
				}
			}
			m["customHexStrings"] = tp.nonce.customHexStrings
		}
		out["nonce"] = m
	}
	if tp.padding != nil {
		m := map[string]any{}
		if tp.padding.maxMiddlePaddingLen != nil {
			v := *tp.padding.maxMiddlePaddingLen
			if v < 0 || v > mieruMaxPaddingLen {
				return nil, fmt.Errorf("PaddingPattern maxMiddlePaddingLen %d out of range [0, %d]", v, mieruMaxPaddingLen)
			}
			m["maxMiddlePaddingLen"] = int(v)
		}
		if tp.padding.maxEndPaddingLen != nil {
			v := *tp.padding.maxEndPaddingLen
			if v < 0 || v > mieruMaxPaddingLen {
				return nil, fmt.Errorf("PaddingPattern maxEndPaddingLen %d out of range [0, %d]", v, mieruMaxPaddingLen)
			}
			m["maxEndPaddingLen"] = int(v)
		}
		out["padding"] = m
	}
	if tp.lowEntropy != nil {
		m := map[string]any{}
		if tp.lowEntropy.mode != nil {
			name, ok := mieruLowEntropyModeNames[*tp.lowEntropy.mode]
			if !ok {
				return nil, fmt.Errorf("LowEntropyPattern mode %d is invalid", *tp.lowEntropy.mode)
			}
			m["mode"] = name
		}
		if tp.lowEntropy.maskRotation != nil {
			name, ok := mieruLowEntropyMaskRotationName(*tp.lowEntropy.maskRotation)
			if !ok {
				return nil, fmt.Errorf("LowEntropyPattern maskRotation %d is invalid", *tp.lowEntropy.maskRotation)
			}
			m["maskRotation"] = name
		}
		out["lowEntropy"] = m
	}
	return out, nil
}

// ValidateMieruTrafficPatternObject validates a protojson TrafficPattern object
// (e.g. from legacy JSON traffic_pattern or after DeepMerge with core_override)
// against the enfein/mieru v3.40.0 schema so invalid configs fail fast in preflight.
func ValidateMieruTrafficPatternObject(obj map[string]any) error {
	if obj == nil {
		return nil
	}
	for k, v := range obj {
		switch k {
		case "seed":
			if v == nil {
				continue
			}
			if _, err := toStrictInt32(v); err != nil {
				return fmt.Errorf("trafficPattern.seed: %w", err)
			}
		case "unlockAll":
			if v == nil {
				continue
			}
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("trafficPattern.unlockAll must be boolean")
			}
		case "tcpFragment":
			if v == nil {
				continue
			}
			sub, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("trafficPattern.tcpFragment must be an object")
			}
			for fk, fv := range sub {
				switch fk {
				case "enable":
					if fv == nil {
						continue
					}
					if _, ok := fv.(bool); !ok {
						return fmt.Errorf("trafficPattern.tcpFragment.enable must be boolean")
					}
				case "maxSleepMs":
					if fv == nil {
						continue
					}
					n, err := toStrictInt32(fv)
					if err != nil || n < 0 || n > mieruMaxTCPFragmentSleepMs {
						return fmt.Errorf("trafficPattern.tcpFragment.maxSleepMs out of range [0, %d]", mieruMaxTCPFragmentSleepMs)
					}
				default:
					return fmt.Errorf("trafficPattern.tcpFragment: unsupported field %q", fk)
				}
			}
		case "nonce":
			if v == nil {
				continue
			}
			sub, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("trafficPattern.nonce must be an object")
			}
			var minV, maxV *int32
			for nk, nv := range sub {
				switch nk {
				case "type":
					if nv == nil {
						continue
					}
					if err := validateNonceTypeValue(nv); err != nil {
						return fmt.Errorf("trafficPattern.nonce.type: %w", err)
					}
				case "applyToAllUDPPacket":
					if nv == nil {
						continue
					}
					if _, ok := nv.(bool); !ok {
						return fmt.Errorf("trafficPattern.nonce.applyToAllUDPPacket must be boolean")
					}
				case "minLen":
					if nv == nil {
						continue
					}
					n, err := toStrictInt32(nv)
					if err != nil || n < 0 || n > mieruMaxNoncePatternLen {
						return fmt.Errorf("trafficPattern.nonce.minLen out of range [0, %d]", mieruMaxNoncePatternLen)
					}
					minV = &n
				case "maxLen":
					if nv == nil {
						continue
					}
					n, err := toStrictInt32(nv)
					if err != nil || n < 0 || n > mieruMaxNoncePatternLen {
						return fmt.Errorf("trafficPattern.nonce.maxLen out of range [0, %d]", mieruMaxNoncePatternLen)
					}
					maxV = &n
				case "customHexStrings":
					if nv == nil {
						continue
					}
					if err := validateCustomHexStringsValue(nv); err != nil {
						return fmt.Errorf("trafficPattern.nonce.customHexStrings: %w", err)
					}
				default:
					return fmt.Errorf("trafficPattern.nonce: unsupported field %q", nk)
				}
			}
			if minV != nil && maxV != nil && *minV > *maxV {
				return fmt.Errorf("trafficPattern.nonce minLen %d is greater than maxLen %d", *minV, *maxV)
			}
		case "padding":
			if v == nil {
				continue
			}
			sub, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("trafficPattern.padding must be an object")
			}
			for pk, pv := range sub {
				switch pk {
				case "maxMiddlePaddingLen", "maxEndPaddingLen":
					if pv == nil {
						continue
					}
					n, err := toStrictInt32(pv)
					if err != nil || n < 0 || n > mieruMaxPaddingLen {
						return fmt.Errorf("trafficPattern.padding.%s out of range [0, %d]", pk, mieruMaxPaddingLen)
					}
				default:
					return fmt.Errorf("trafficPattern.padding: unsupported field %q", pk)
				}
			}
		case "lowEntropy":
			if v == nil {
				continue
			}
			sub, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("trafficPattern.lowEntropy must be an object")
			}
			for lk, lv := range sub {
				switch lk {
				case "mode":
					if lv == nil {
						continue
					}
					if err := validateLowEntropyModeValue(lv); err != nil {
						return fmt.Errorf("trafficPattern.lowEntropy.mode: %w", err)
					}
				case "maskRotation":
					if lv == nil {
						continue
					}
					if err := validateLowEntropyMaskRotationValue(lv); err != nil {
						return fmt.Errorf("trafficPattern.lowEntropy.maskRotation: %w", err)
					}
				default:
					return fmt.Errorf("trafficPattern.lowEntropy: unsupported field %q", lk)
				}
			}
		default:
			return fmt.Errorf("trafficPattern: unsupported field %q", k)
		}
	}
	return nil
}

func validateNonceTypeValue(v any) error {
	if s, ok := v.(string); ok {
		if _, exists := mieruNonceTypeByName[s]; exists {
			return nil
		}
		return fmt.Errorf("invalid enum value")
	}
	n, err := toStrictInt32(v)
	if err != nil {
		return err
	}
	if _, exists := mieruNonceTypeNames[n]; !exists {
		return fmt.Errorf("invalid enum %d", n)
	}
	return nil
}

func validateLowEntropyModeValue(v any) error {
	if s, ok := v.(string); ok {
		if _, exists := mieruLowEntropyModeByName[s]; exists {
			return nil
		}
		return fmt.Errorf("invalid enum value")
	}
	n, err := toStrictInt32(v)
	if err != nil {
		return err
	}
	if _, exists := mieruLowEntropyModeNames[n]; !exists {
		return fmt.Errorf("invalid enum %d", n)
	}
	return nil
}

func validateLowEntropyMaskRotationValue(v any) error {
	if s, ok := v.(string); ok {
		if _, ok := mieruLowEntropyMaskRotationFromName(s); ok {
			return nil
		}
		return fmt.Errorf("invalid enum value")
	}
	n, err := toStrictInt32(v)
	if err != nil {
		return err
	}
	if _, ok := mieruLowEntropyMaskRotationName(n); !ok {
		return fmt.Errorf("invalid enum %d", n)
	}
	return nil
}

func validateCustomHexStringsValue(v any) error {
	checkOne := func(idx int, s string) error {
		decoded, err := hex.DecodeString(s)
		if err != nil {
			return fmt.Errorf("[%d] is not valid hex", idx)
		}
		if len(decoded) > mieruMaxNoncePatternLen {
			return fmt.Errorf("[%d] exceeds %d bytes", idx, mieruMaxNoncePatternLen)
		}
		return nil
	}
	switch arr := v.(type) {
	case []string:
		for i, s := range arr {
			if err := checkOne(i, s); err != nil {
				return err
			}
		}
		return nil
	case []any:
		for i, item := range arr {
			s, ok := item.(string)
			if !ok {
				return fmt.Errorf("[%d] must be string", i)
			}
			if err := checkOne(i, s); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("must be array of hex strings")
	}
}

func toStrictInt32(v any) (int32, error) {
	switch x := v.(type) {
	case int:
		if x < math.MinInt32 || x > math.MaxInt32 {
			return 0, fmt.Errorf("out of int32 range")
		}
		return int32(x), nil
	case int32:
		return x, nil
	case int64:
		if x < math.MinInt32 || x > math.MaxInt32 {
			return 0, fmt.Errorf("out of int32 range")
		}
		return int32(x), nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < math.MinInt32 || x > math.MaxInt32 {
			return 0, fmt.Errorf("must be int32")
		}
		return int32(x), nil
	default:
		return 0, fmt.Errorf("must be integer")
	}
}

func checkJSONDepth(v any, depth int) error {
	if depth > maxMieruTrafficPatternDepth {
		return fmt.Errorf("JSON traffic_pattern nesting too deep")
	}
	switch x := v.(type) {
	case map[string]any:
		for _, child := range x {
			if err := checkJSONDepth(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := checkJSONDepth(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeMieruTCPFragmentWire(b []byte, dst *decodedTCPFragment) error {
	for i := 0; i < len(b); {
		fieldNum, wireType, n, err := readProtoTag(b[i:])
		if err != nil {
			return fmt.Errorf("TCPFragment: %w", err)
		}
		i += n
		if wireType != 0 {
			return fmt.Errorf("TCPFragment field %d: invalid wire type %d", fieldNum, wireType)
		}
		switch fieldNum {
		case 1: // optional bool enable
			v, m, err := readProtoBool(b[i:])
			if err != nil {
				return fmt.Errorf("TCPFragment.enable: %w", err)
			}
			i += m
			dst.enable = &v
		case 2: // optional int32 maxSleepMs
			v, m, err := readProtoInt32(b[i:])
			if err != nil {
				return fmt.Errorf("TCPFragment.maxSleepMs: %w", err)
			}
			i += m
			dst.maxSleepMs = &v
		default:
			return fmt.Errorf("TCPFragment: unsupported field %d", fieldNum)
		}
	}
	return nil
}

func decodeMieruNoncePatternWire(b []byte, dst *decodedNoncePattern) error {
	for i := 0; i < len(b); {
		fieldNum, wireType, n, err := readProtoTag(b[i:])
		if err != nil {
			return fmt.Errorf("NoncePattern: %w", err)
		}
		i += n
		switch fieldNum {
		case 1: // optional NonceType type
			if wireType != 0 {
				return fmt.Errorf("NoncePattern.type: invalid wire type %d", wireType)
			}
			v, m, err := readProtoInt32(b[i:])
			if err != nil {
				return fmt.Errorf("NoncePattern.type: %w", err)
			}
			i += m
			dst.typ = &v
		case 2: // optional bool applyToAllUDPPacket
			if wireType != 0 {
				return fmt.Errorf("NoncePattern.applyToAllUDPPacket: invalid wire type %d", wireType)
			}
			v, m, err := readProtoBool(b[i:])
			if err != nil {
				return fmt.Errorf("NoncePattern.applyToAllUDPPacket: %w", err)
			}
			i += m
			dst.applyToAllUDPPacket = &v
		case 3: // optional int32 minLen
			if wireType != 0 {
				return fmt.Errorf("NoncePattern.minLen: invalid wire type %d", wireType)
			}
			v, m, err := readProtoInt32(b[i:])
			if err != nil {
				return fmt.Errorf("NoncePattern.minLen: %w", err)
			}
			i += m
			dst.minLen = &v
		case 4: // optional int32 maxLen
			if wireType != 0 {
				return fmt.Errorf("NoncePattern.maxLen: invalid wire type %d", wireType)
			}
			v, m, err := readProtoInt32(b[i:])
			if err != nil {
				return fmt.Errorf("NoncePattern.maxLen: %w", err)
			}
			i += m
			dst.maxLen = &v
		case 5: // repeated string customHexStrings
			if wireType != 2 {
				return fmt.Errorf("NoncePattern.customHexStrings: invalid wire type %d", wireType)
			}
			raw, m, err := readProtoBytes(b[i:])
			if err != nil {
				return fmt.Errorf("NoncePattern.customHexStrings: %w", err)
			}
			if !utf8.Valid(raw) {
				return fmt.Errorf("NoncePattern.customHexStrings: invalid UTF-8")
			}
			i += m
			dst.customHexStrings = append(dst.customHexStrings, string(raw))
		default:
			return fmt.Errorf("NoncePattern: unsupported field %d", fieldNum)
		}
	}
	return nil
}

func decodeMieruPaddingPatternWire(b []byte, dst *decodedPaddingPattern) error {
	for i := 0; i < len(b); {
		fieldNum, wireType, n, err := readProtoTag(b[i:])
		if err != nil {
			return fmt.Errorf("PaddingPattern: %w", err)
		}
		i += n
		if wireType != 0 {
			return fmt.Errorf("PaddingPattern field %d: invalid wire type %d", fieldNum, wireType)
		}
		switch fieldNum {
		case 1: // optional int32 maxMiddlePaddingLen
			v, m, err := readProtoInt32(b[i:])
			if err != nil {
				return fmt.Errorf("PaddingPattern.maxMiddlePaddingLen: %w", err)
			}
			i += m
			dst.maxMiddlePaddingLen = &v
		case 2: // optional int32 maxEndPaddingLen
			v, m, err := readProtoInt32(b[i:])
			if err != nil {
				return fmt.Errorf("PaddingPattern.maxEndPaddingLen: %w", err)
			}
			i += m
			dst.maxEndPaddingLen = &v
		default:
			return fmt.Errorf("PaddingPattern: unsupported field %d", fieldNum)
		}
	}
	return nil
}

func decodeMieruLowEntropyPatternWire(b []byte, dst *decodedLowEntropyPattern) error {
	for i := 0; i < len(b); {
		fieldNum, wireType, n, err := readProtoTag(b[i:])
		if err != nil {
			return fmt.Errorf("LowEntropyPattern: %w", err)
		}
		i += n
		if wireType != 0 {
			return fmt.Errorf("LowEntropyPattern field %d: invalid wire type %d", fieldNum, wireType)
		}
		switch fieldNum {
		case 1: // optional LowEntropyMode mode
			v, m, err := readProtoInt32(b[i:])
			if err != nil {
				return fmt.Errorf("LowEntropyPattern.mode: %w", err)
			}
			i += m
			dst.mode = &v
		case 2: // optional LowEntropyMaskRotation maskRotation
			v, m, err := readProtoInt32(b[i:])
			if err != nil {
				return fmt.Errorf("LowEntropyPattern.maskRotation: %w", err)
			}
			i += m
			dst.maskRotation = &v
		default:
			return fmt.Errorf("LowEntropyPattern: unsupported field %d", fieldNum)
		}
	}
	return nil
}

func readProtoTag(b []byte) (fieldNum, wireType uint64, n int, err error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, 0, fmt.Errorf("truncated tag varint")
	}
	if n < 0 {
		return 0, 0, 0, fmt.Errorf("tag varint overflow")
	}
	fieldNum = v >> 3
	wireType = v & 0x7
	if fieldNum == 0 {
		return 0, 0, 0, fmt.Errorf("invalid field number 0")
	}
	if wireType == 3 || wireType == 4 || wireType > 5 {
		return 0, 0, 0, fmt.Errorf("unsupported wire type %d", wireType)
	}
	return fieldNum, wireType, n, nil
}

func readProtoInt32(b []byte) (int32, int, error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, fmt.Errorf("truncated varint")
	}
	if n < 0 {
		return 0, 0, fmt.Errorf("varint overflow")
	}
	i32 := int32(v)
	if uint64(int64(i32)) != v {
		return 0, 0, fmt.Errorf("value %d overflows int32", v)
	}
	return i32, n, nil
}

func readProtoBool(b []byte) (bool, int, error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return false, 0, fmt.Errorf("truncated bool varint")
	}
	if n < 0 {
		return false, 0, fmt.Errorf("bool varint overflow")
	}
	if v > 1 {
		return false, 0, fmt.Errorf("invalid bool value %d", v)
	}
	return v == 1, n, nil
}

func readProtoBytes(b []byte) ([]byte, int, error) {
	l, n := binary.Uvarint(b)
	if n == 0 {
		return nil, 0, fmt.Errorf("truncated length varint")
	}
	if n < 0 {
		return nil, 0, fmt.Errorf("length varint overflow")
	}
	rem := b[n:]
	if l > uint64(len(rem)) {
		return nil, 0, fmt.Errorf("length %d exceeds remaining %d bytes", l, len(rem))
	}
	return rem[:int(l)], n + int(l), nil
}
