package hybrid

import (
	"encoding/json"
	"strconv"
)

func jsonMarshal(v any) ([]byte, error)      { return json.Marshal(v) }
func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }
func uintToString(v uint64) string           { return strconv.FormatUint(v, 10) }
