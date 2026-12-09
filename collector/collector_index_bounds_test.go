// Copyright 2026 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package collector

import "testing"

// Regression test for the unbounded-allocation hardening: a variable-length
// OctetString/DisplayString index whose declared length is read from the
// (untrusted, device-supplied) SNMP response OID must not drive an unbounded
// make([]int, length)/make([]byte, length). A crafted huge length is clamped
// to maxIndexOctetStringLength instead of OOM-ing or panicking in makeslice.
func TestIndexOidsAsStringBoundsVariableLength(t *testing.T) {
	// A huge declared length with only one sub-identifier present must be clamped.
	for _, typ := range []string{"OctetString", "DisplayString"} {
		s, _, _ := indexOidsAsString([]int{1 << 31}, typ, 0, false, nil)
		// DisplayString -> len(parts); OctetString -> "0x"+hex (2x). Allow margin.
		if len(s) > maxIndexOctetStringLength*2+16 {
			t.Fatalf("%s index length not bounded: got %d", typ, len(s))
		}
	}
	// An absurd declared length must no longer reach make([]..., N) and panic.
	_, _, _ = indexOidsAsString([]int{1 << 62}, "DisplayString", 0, false, nil)
}
