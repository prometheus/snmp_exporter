// Copyright 2018 The Prometheus Authors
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

import (
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"

	kingpin "github.com/alecthomas/kingpin/v2"
	"github.com/gosnmp/gosnmp"
	io_prometheus_client "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/snmp_exporter/config"
	"github.com/prometheus/snmp_exporter/scraper"
)

func TestPduToSample(t *testing.T) {
	cases := []struct {
		pdu             *gosnmp.SnmpPDU
		indexOids       []int
		metric          *config.Metric
		oidToPdu        map[string]gosnmp.SnmpPDU
		expectedMetrics []string
		shouldErr       bool
	}{
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Value: "SomeStringValue",
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "TestMetricName",
				Oid:  "1.1.1.1.1",
				Help: "HelpText",
				RegexpExtracts: map[string][]config.RegexpExtract{
					"Extension": {
						{
							Regex: config.Regexp{
								regexp.MustCompile(".*"),
							},
							Value: "5",
						},
					},
				},
			},
			oidToPdu: make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{
				`Desc{fqName: "TestMetricNameExtension", help: "HelpText (regex extracted)", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:5}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Value: "SomeStringValue",
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "TestMetricName",
				Oid:  "1.1.1.1.1",
				Help: "HelpText",
				RegexpExtracts: map[string][]config.RegexpExtract{
					"Extension": {
						{
							Regex: config.Regexp{
								regexp.MustCompile(".*"),
							},
							Value: "",
						},
					},
				},
			},
			expectedMetrics: []string{},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Value: "SomeStringValue",
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "TestMetricName",
				Oid:  "1.1.1.1.1",
				Help: "HelpText",
				RegexpExtracts: map[string][]config.RegexpExtract{
					"Extension": {
						{
							Regex: config.Regexp{
								regexp.MustCompile("(will_not_match)"),
							},
							Value: "",
						},
					},
				},
			},
			expectedMetrics: []string{},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Value: 2,
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "TestMetricName",
				Oid:  "1.1.1.1.1",
				Help: "HelpText",
				RegexpExtracts: map[string][]config.RegexpExtract{
					"Status": {
						{
							Regex: config.Regexp{
								regexp.MustCompile(".*"),
							},
							Value: "5",
						},
					},
				},
			},
			expectedMetrics: []string{
				`Desc{fqName: "TestMetricNameStatus", help: "HelpText (regex extracted)", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:5}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Value: "Test value 4.42 123 999",
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "TestMetricName",
				Oid:  "1.1.1.1.1",
				Help: "HelpText",
				RegexpExtracts: map[string][]config.RegexpExtract{
					"Blank": {
						{
							Regex: config.Regexp{
								regexp.MustCompile("^XXXX$"),
							},
							Value: "4",
						},
					},
					"Extension": {
						{
							Regex: config.Regexp{
								regexp.MustCompile(".*"),
							},
							Value: "5",
						},
					},
					"MultipleRegexes": {
						{
							Regex: config.Regexp{
								regexp.MustCompile("^XXXX$"),
							},
							Value: "123",
						},
						{
							Regex: config.Regexp{
								regexp.MustCompile("123.*"),
							},
							Value: "999",
						},
						{
							Regex: config.Regexp{
								regexp.MustCompile(".*"),
							},
							Value: "777",
						},
					},
					"Template": {
						{
							Regex: config.Regexp{
								regexp.MustCompile(`(\d.\d+)`),
							},
							Value: "$1",
						},
					},
				},
			},
			oidToPdu: make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{
				`Desc{fqName: "TestMetricNameExtension", help: "HelpText (regex extracted)", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:5}`,
				`Desc{fqName: "TestMetricNameMultipleRegexes", help: "HelpText (regex extracted)", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:999}`,
				`Desc{fqName: "TestMetricNameTemplate", help: "HelpText (regex extracted)", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:4.42}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Value: "70",
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name:  "TestMetricName",
				Oid:   "1.1.1.1.1",
				Help:  "HelpText",
				Scale: 0.1,
				RegexpExtracts: map[string][]config.RegexpExtract{
					"": {
						{
							Regex: config.Regexp{regexp.MustCompile(`(.*)`)},
							Value: "$1",
						},
					},
				},
			},
			oidToPdu: make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{
				`Desc{fqName: "TestMetricName", help: "HelpText (regex extracted)", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:7}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Value: "10",
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name:   "TestMetricName",
				Oid:    "1.1.1.1.1",
				Help:   "HelpText",
				Offset: 5,
				RegexpExtracts: map[string][]config.RegexpExtract{
					"": {
						{
							Regex: config.Regexp{regexp.MustCompile(`(.*)`)},
							Value: "$1",
						},
					},
				},
			},
			oidToPdu: make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{
				`Desc{fqName: "TestMetricName", help: "HelpText (regex extracted)", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:15}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: 2,
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.1.1.1.1",
				Type: "counter",
				Help: "Help string",
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {}} counter:{value:2}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: 2,
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.1.1.1.1",
				Type: "gauge",
				Help: "Help string",
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:2}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: 420,
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name:  "test_metric",
				Oid:   "1.1.1.1.1",
				Type:  "gauge",
				Help:  "Help string",
				Scale: 0.1,
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:42}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: 70,
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name:   "test_metric",
				Oid:    "1.1.1.1.1",
				Type:   "gauge",
				Help:   "Help string",
				Offset: -1.0,
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:69}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: 2,
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name:   "test_metric",
				Oid:    "1.1.1.1.1",
				Type:   "gauge",
				Help:   "Help string",
				Offset: 2.0,
				Scale:  -1.0,
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:0}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: -2,
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.1.1.1.1",
				Help: "Help string",
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"-2"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.OpaqueFloat,
				Value: float32(3.0),
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.1.1.1.1",
				Type: "gauge",
				Help: "Help string",
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:3}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.OpaqueDouble,
				Value: float64(3.0),
			},
			indexOids: []int{},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.1.1.1.1",
				Type: "gauge",
				Help: "Help string",
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {}} gauge:{value:3}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: 3,
			},
			indexOids: []int{2, 65, 65},
			metric: &config.Metric{
				Name:    "test_metric",
				Oid:     "1.1.1.1.1",
				Type:    "gauge",
				Help:    "Help string",
				Indexes: []*config.Index{{Labelname: "foo", Type: "DisplayString"}},
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {foo}} label:{name:"foo" value:"AA"} gauge:{value:3}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: 3,
			},
			indexOids: []int{2, 65, 255},
			metric: &config.Metric{
				Name:    "test_metric",
				Oid:     "1.1.1.1.1",
				Type:    "gauge",
				Help:    "Help string",
				Indexes: []*config.Index{{Labelname: "foo", Type: "DisplayString"}},
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {foo}} label:{name:"foo" value:"A�"} gauge:{value:3}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1.1.1.1",
				Type:  gosnmp.Integer,
				Value: 3,
			},
			indexOids: []int{2, 65, 255},
			metric: &config.Metric{
				Name:    "test_metric",
				Oid:     "1.1.1.1.1",
				Type:    "gauge",
				Help:    "Help string",
				Indexes: []*config.Index{{Labelname: "foo", Type: "DisplayString"}},
				RegexpExtracts: map[string][]config.RegexpExtract{
					"": {{Value: "1", Regex: config.Regexp{regexp.MustCompile(".*")}}},
				},
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {foo}} label:{name:"foo" value:"A�"} gauge:{value:3}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.42.2",
				Value: []byte{4, 5, 6, 7},
			},
			indexOids: []int{2},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.42",
				Type: "InetAddress",
				Help: "Help string",
			},
			oidToPdu:        map[string]gosnmp.SnmpPDU{"1.41.2": {Value: 1}},
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"4.5.6.7"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.42.2",
				Value: []byte{4, 5, 6, 7},
			},
			indexOids: []int{2},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.42",
				Type: "InetAddressMissingSize",
				Help: "Help string",
			},
			oidToPdu:        map[string]gosnmp.SnmpPDU{"1.41.2": {Value: 1}},
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"4.5.6.7"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.42.2",
				Value: []byte{4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19},
			},
			indexOids: []int{2},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.42",
				Type: "InetAddress",
				Help: "Help string",
			},
			oidToPdu:        map[string]gosnmp.SnmpPDU{"1.41.2": {Value: 2}},
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"0405:0607:0809:0A0B:0C0D:0E0F:1011:1213"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.42.2",
				Value: []byte{4, 5, 6, 7, 8},
			},
			indexOids: []int{2},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.42",
				Type: "InetAddress",
				Help: "Help string",
			},
			oidToPdu:        map[string]gosnmp.SnmpPDU{"1.41.2": {Value: 3}},
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"0x0405060708"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.42.2",
				Value: []byte{4, 5, 6, 7},
			},
			indexOids: []int{2},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.42",
				Type: "InetAddress",
				Help: "Help string",
			},
			oidToPdu:        make(map[string]gosnmp.SnmpPDU),
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"0x04050607"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.42.2",
				Value: []byte{4, 5, 6, 7, 8, 9},
			},
			indexOids: []int{2},
			metric: &config.Metric{
				Name: "test_metric",
				Oid:  "1.42",
				Type: "LldpPortId",
				Help: "Help string",
			},
			oidToPdu:        map[string]gosnmp.SnmpPDU{"1.41.2": {Value: 3}},
			expectedMetrics: []string{`Desc{fqName: "test_metric", help: "Help string", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"04:05:06:07:08:09"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: 2,
			},
			metric: &config.Metric{
				Name:       "test_metric",
				Oid:        "1.1",
				Type:       "EnumAsInfo",
				Help:       "Help string",
				EnumValues: map[int]string{0: "foo", 1: "bar", 2: "baz"},
			},
			expectedMetrics: []string{`Desc{fqName: "test_metric_info", help: "Help string (EnumAsInfo)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"baz"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: 3,
			},
			metric: &config.Metric{
				Name:       "test_metric",
				Oid:        "1.1",
				Type:       "EnumAsInfo",
				Help:       "Help string",
				EnumValues: map[int]string{0: "foo", 1: "bar", 2: "baz"},
			},
			expectedMetrics: []string{`Desc{fqName: "test_metric_info", help: "Help string (EnumAsInfo)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"3"} gauge:{value:1}`},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: 2,
			},
			metric: &config.Metric{
				Name:       "test_metric",
				Oid:        "1.1",
				Type:       "EnumAsStateSet",
				Help:       "Help string",
				EnumValues: map[int]string{0: "foo", 1: "bar", 2: "baz"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (EnumAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"foo"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (EnumAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"bar"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (EnumAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"baz"} gauge:{value:1}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: 3,
			},
			metric: &config.Metric{
				Name:       "test_metric",
				Oid:        "1.1",
				Type:       "EnumAsStateSet",
				Help:       "Help string",
				EnumValues: map[int]string{0: "foo", 1: "bar", 2: "baz"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (EnumAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"foo"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (EnumAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"bar"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (EnumAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"baz"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (EnumAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"3"} gauge:{value:1}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: []byte{1<<7 + 1<<6, 1 << 7, 1 << 0},
			},
			metric: &config.Metric{
				Name:       "test_metric",
				Oid:        "1.1",
				Type:       "Bits",
				Help:       "Help string",
				EnumValues: map[int]string{0: "foo", 1: "bar", 2: "baz", 8: "byte2msb", 15: "byte2lsb", 16: "byte3msb", 23: "byte3lsb", 24: "missing"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"foo"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"bar"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"baz"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"byte2msb"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"byte2lsb"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"byte3msb"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"byte3lsb"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"missing"} gauge:{value:0}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.OctetString,
				Value: []byte{1 << 7},
			},
			metric: &config.Metric{
				Name:       "test_metric",
				Oid:        "1.1",
				Type:       "Bits",
				Help:       "Help string",
				EnumValues: map[int]string{-1: "bad", 0: "foo"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"bad"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (Bits)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"foo"} gauge:{value:1}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: 0b101001,
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{0: "normalOperation", 1: "startUp", 3: "normalWithWarning", 5: "abnormalOperation", 40: "unused"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"normalOperation"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"startUp"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"normalWithWarning"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"abnormalOperation"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"unused"} gauge:{value:0}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Gauge32,
				Value: uint(1 << 31),
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{0: "low", 31: "high"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"low"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"high"} gauge:{value:1}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.TimeTicks,
				Value: uint32(1 << 2),
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{2: "bit2", 3: "bit3"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"bit2"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"bit3"} gauge:{value:0}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Counter64,
				Value: uint64(1<<63 | 1),
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{0: "low", 1: "next", 63: "high"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"low"} gauge:{value:1}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"next"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"high"} gauge:{value:1}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: -2147483648,
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{0: "low", 31: "sign"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"low"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"sign"} gauge:{value:1}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: 1,
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{-1: "bad", 0: "low"},
			},
			expectedMetrics: []string{
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"bad"} gauge:{value:0}`,
				`Desc{fqName: "test_metric", help: "Help string (BitsAsStateSet)", unit: "", constLabels: {}, variableLabels: {test_metric}} label:{name:"test_metric" value:"low"} gauge:{value:1}`,
			},
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.OctetString,
				Value: []byte{0x80},
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{0: "foo"},
			},
			shouldErr: true,
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.OpaqueFloat,
				Value: float32(1.5),
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{0: "foo"},
			},
			shouldErr: true,
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Null,
				Value: nil,
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{0: "foo"},
			},
			shouldErr: true,
		},
		{
			pdu: &gosnmp.SnmpPDU{
				Name:  "1.1",
				Type:  gosnmp.Integer,
				Value: 1,
			},
			metric: &config.Metric{
				Name:      "test_metric",
				Oid:       "1.1",
				Type:      "BitsAsStateSet",
				Help:      "Help string",
				BitValues: map[int]string{0: "foo"},
				Indexes:   []*config.Index{{Labelname: "test_metric", Type: "gauge"}},
			},
			shouldErr: true,
		},
	}

	for _, c := range cases {
		metrics := pduToSamples(c.indexOids, c.pdu, c.metric, c.oidToPdu, promslog.NewNopLogger(), Metrics{})
		metric := &io_prometheus_client.Metric{}
		expected := map[string]struct{}{}
		for _, e := range c.expectedMetrics {
			expected[e] = struct{}{}
		}
		errHappened := false
		for _, m := range metrics {
			err := m.Write(metric)
			if err != nil {
				if c.shouldErr {
					errHappened = true
					continue
				}
				t.Fatalf("Error writing metric: %v", err)
			}
			got := strings.ReplaceAll(m.Desc().String()+" "+metric.String(), "  ", " ")
			if _, ok := expected[got]; !ok {
				t.Errorf("Got metric:      %v", got)
			} else {
				delete(expected, got)
			}
		}
		for e := range expected {
			t.Errorf("Expected metric: %v, but was not returned.", e)
		}
		if !errHappened && c.shouldErr {
			t.Fatalf("Was expecting error, but none returned.")
		}
	}
}

func TestGetPduValue(t *testing.T) {
	pdu := &gosnmp.SnmpPDU{
		Value: uint64(1 << 63),
		Type:  gosnmp.Counter64,
	}
	value := getPduValue(pdu)
	if value <= 0 {
		t.Fatalf("Got negative value for PDU value type Counter64: %v", value)
	}
}

func TestGetPduLargeValue(t *testing.T) {
	_, err := kingpin.CommandLine.Parse([]string{})
	if err != nil {
		t.Fatal(err)
	}

	pdu := &gosnmp.SnmpPDU{
		Value: uint64(19007199254740992),
		Type:  gosnmp.Counter64,
	}
	value := getPduValue(pdu)
	if value != 992800745259008.0 {
		t.Fatalf("Got incorrect counter wrapping for Counter64: %v", value)
	}

	_, err = kingpin.CommandLine.Parse([]string{"--no-snmp.wrap-large-counters"})
	if err != nil {
		t.Fatal(err)
	}

	pdu = &gosnmp.SnmpPDU{
		Value: uint64(19007199254740992),
		Type:  gosnmp.Counter64,
	}
	value = getPduValue(pdu)
	if value != 19007199254740990.0 {
		t.Fatalf("Got incorrect rounded float for Counter64: %v", value)
	}
}

func TestNtpTimestamp(t *testing.T) {
	cases := []struct {
		name   string
		pdu    *gosnmp.SnmpPDU
		result float64
		err    bool
	}{
		{
			name:   "valid NTP timestamp",
			pdu:    &gosnmp.SnmpPDU{Value: []byte{235, 6, 119, 246, 48, 209, 11, 59}},
			result: 1.734080886e+09,
			err:    false,
		},
		{
			name:   "invalid type (integer instead of bytes)",
			pdu:    &gosnmp.SnmpPDU{Value: 42},
			result: 0,
			err:    true,
		},
		{
			name:   "too short data",
			pdu:    &gosnmp.SnmpPDU{Value: []byte{1, 2, 3}},
			result: 0,
			err:    true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseNtpTimestamp(c.pdu)
			if c.err && err == nil {
				t.Errorf("parseNtpTimestamp(%v): expected error, got nil", c.pdu)
			}
			if !c.err && err != nil {
				t.Errorf("parseNtpTimestamp(%v): unexpected error: %v", c.pdu, err)
			}
			if got != c.result {
				t.Errorf("parseNtpTimestamp(%v) result: got %v, want %v", c.pdu, got, c.result)
			}
		})
	}
}

func TestOidToList(t *testing.T) {
	cases := []struct {
		oid    string
		result []int
	}{
		{
			oid:    "1",
			result: []int{1},
		},
		{
			oid:    "1.2.3.4",
			result: []int{1, 2, 3, 4},
		},
	}
	for _, c := range cases {
		got := oidToList(c.oid)
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("oidToList(%v): got %v, want %v", c.oid, got, c.result)
		}
	}
}

func TestSplitOid(t *testing.T) {
	cases := []struct {
		oid        []int
		count      int
		resultHead []int
		resultTail []int
	}{
		{
			oid:        []int{1, 2, 3, 4},
			count:      2,
			resultHead: []int{1, 2},
			resultTail: []int{3, 4},
		},
		{
			oid:        []int{1, 2},
			count:      4,
			resultHead: []int{1, 2, 0, 0},
			resultTail: []int{},
		},
		{
			oid:        []int{},
			count:      2,
			resultHead: []int{0, 0},
			resultTail: []int{},
		},
	}
	for _, c := range cases {
		head, tail := splitOid(c.oid, c.count)
		if !reflect.DeepEqual(head, c.resultHead) || !reflect.DeepEqual(tail, c.resultTail) {
			t.Errorf("splitOid(%v, %d): got [%v, %v], want [%v, %v]", c.oid, c.count, head, tail, c.resultHead, c.resultTail)
		}
	}
}

func TestPduValueAsString(t *testing.T) {
	cases := []struct {
		pdu         *gosnmp.SnmpPDU
		typ         string
		displayHint string
		result      string
	}{
		{
			pdu:    &gosnmp.SnmpPDU{Value: int(-1)},
			result: "-1",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: uint(1)},
			result: "1",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: uint32(1)},
			result: "1",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: uint64(1)},
			result: "1",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: ".1.2.3.4", Type: gosnmp.ObjectIdentifier},
			result: "1.2.3.4",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: "1.2.3.4", Type: gosnmp.IPAddress},
			result: "1.2.3.4",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{}},
			result: "",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{65, 66}},
			typ:    "DisplayString",
			result: "AB",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{127, 128, 255, 0}},
			result: "0x7F80FF00",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{127, 128, 255, 0}},
			typ:    "OctetString",
			result: "0x7F80FF00",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{1, 2, 3, 4}},
			typ:    "InetAddressIPv4",
			result: "1.2.3.4",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}},
			typ:    "InetAddressIPv6",
			result: "0102:0304:0506:0708:090A:0B0C:0D0E:0F10",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{2, 0}},
			typ:    "Bits",
			result: "0x0200",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: nil},
			result: "",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: float32(10.1), Type: gosnmp.OpaqueFloat},
			result: "10.1",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: 10.1, Type: gosnmp.OpaqueDouble},
			result: "10.1",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{115, 97, 110, 101, 253, 190, 214}},
			typ:    "DisplayString",
			result: "sane�",
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}},
			typ:    "PhysAddress48",
			result: "00:1A:2B:3C:4D:5E",
		},
		{
			pdu:         &gosnmp.SnmpPDU{Value: []byte{192, 168, 1, 1}},
			typ:         "OctetString",
			displayHint: "1d.1d.1d.1d",
			result:      "192.168.1.1",
		},
		{
			pdu:         &gosnmp.SnmpPDU{Value: []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}},
			displayHint: "1x:",
			result:      "00:1A:2B:3C:4D:5E",
		},
		{
			pdu:         &gosnmp.SnmpPDU{Value: []byte{65, 66}},
			typ:         "DisplayString",
			displayHint: "1x:",
			result:      "AB",
		},
		{
			pdu:         &gosnmp.SnmpPDU{Value: []byte{127, 128, 255, 0}},
			typ:         "OctetString",
			displayHint: "z",
			result:      "0x7F80FF00",
		},
	}
	for _, c := range cases {
		got := pduValueAsString(c.pdu, c.typ, c.displayHint, Metrics{})
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("pduValueAsString(%v, %q, %q): got %q, want %q", c.pdu, c.typ, c.displayHint, got, c.result)
		}
	}
}

func TestParseDateAndTime(t *testing.T) {
	cases := []struct {
		pdu    *gosnmp.SnmpPDU
		result float64
		err    error
	}{
		// No timezone, use UTC
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{7, 226, 8, 15, 8, 1, 15, 0}},
			result: 1534320075,
			err:    nil,
		},
		// +0200
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{7, 226, 8, 15, 8, 1, 15, 0, 43, 2, 0}},
			result: 1534312875,
			err:    nil,
		},
		{
			pdu:    &gosnmp.SnmpPDU{Value: []byte{0}},
			result: 0,
			err:    errors.New("invalid DateAndTime length 1"),
		},
	}
	for _, c := range cases {
		got, err := parseDateAndTime(c.pdu)
		if !reflect.DeepEqual(err, c.err) {
			t.Errorf("parseDateAndTime(%v) error: got %v, want %v", c.pdu, err, c.err)
		}
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("parseDateAndTime(%v) result: got %v, want %v", c.pdu, got, c.result)
		}
	}
}

func TestParseDateAndTimeWithPattern(t *testing.T) {
	cases := []struct {
		pdu       *gosnmp.SnmpPDU
		metric    config.Metric
		result    float64
		shouldErr bool
	}{
		{
			pdu:       &gosnmp.SnmpPDU{Value: "Apr 01 2025"},
			metric:    config.Metric{DateTimePattern: "%b %d %Y"},
			result:    1.7434656e+09,
			shouldErr: false,
		},
		{
			pdu:       &gosnmp.SnmpPDU{Value: "ABC"},
			metric:    config.Metric{DateTimePattern: "%b %d %Y"},
			result:    0,
			shouldErr: true,
		},
	}
	for _, c := range cases {
		got, err := parseDateAndTimeWithPattern(&c.metric, c.pdu, Metrics{})
		if c.shouldErr && err == nil {
			t.Fatalf("Was expecting error, but none returned.")
		}
		if !c.shouldErr && err != nil {
			t.Fatalf("Was expecting no error, but one returned.")
		}
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("parseDateAndTime(%v) result: got %v, want %v", c.pdu, got, c.result)
		}
	}
}

func TestParseFloatString(t *testing.T) {
	cases := []struct {
		pdu       *gosnmp.SnmpPDU
		metric    config.Metric
		result    float64
		shouldErr bool
	}{
		{
			pdu:       &gosnmp.SnmpPDU{Value: "3.14159"},
			result:    3.14159,
			shouldErr: false,
		},
		{
			pdu:       &gosnmp.SnmpPDU{Value: " 3.14159 "},
			result:    3.14159,
			shouldErr: false,
		},
		{
			pdu:       &gosnmp.SnmpPDU{Value: "ABC"},
			result:    0,
			shouldErr: true,
		},
	}
	for _, c := range cases {
		got, err := parseFloatString(c.pdu, Metrics{})
		if c.shouldErr && err == nil {
			t.Fatalf("Was expecting error, but none returned.")
		}
		if !c.shouldErr && err != nil {
			t.Fatalf("Was expecting no error, but one returned.")
		}
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("parseFloatString(%v) result: got %v, want %v", c.pdu, got, c.result)
		}
	}
}

// Every type listed as renderable must be handled by indexOidsAsString
// rather than hitting its unknown-type panic.
func TestRenderableIndexTypes(t *testing.T) {
	for typ := range config.RenderableIndexTypes {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("indexOidsAsString panicked for type %s: %v", typ, r)
				}
			}()
			indexOidsAsString([]int{4, 1, 2, 3, 4, 5, 6, 7, 8}, typ, 0, false, nil)
		}()
	}
}

func TestIndexesToLabels(t *testing.T) {
	cases := []struct {
		oid      []int
		metric   config.Metric
		oidToPdu map[string]gosnmp.SnmpPDU
		result   map[string]string
	}{
		{
			oid:      []int{},
			metric:   config.Metric{},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{},
		},
		{
			oid:      []int{4},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "gauge"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "4"},
		},
		{
			oid: []int{3, 4},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "a", Type: "gauge"}, {Labelname: "b", Type: "gauge"}},
				Lookups: []*config.Lookup{{Labels: []string{"a", "b"}, Labelname: "l", Oid: "1.2"}},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.2.3.4": {Value: "eth0"}},
			result:   map[string]string{"a": "3", "b": "4", "l": "eth0"},
		},
		{
			oid: []int{4},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "l", Type: "gauge"}},
				Lookups: []*config.Lookup{{Labels: []string{"l"}, Labelname: "l", Oid: "1.2.3"}},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.2.3.4": {Value: "eth0"}},
			result:   map[string]string{"l": "eth0"},
		},
		{
			oid: []int{4},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "l", Type: "gauge"}},
				Lookups: []*config.Lookup{{Labels: []string{"l"}, Labelname: "l", Oid: "1.2.3", Type: "InetAddressIPv4"}},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.2.3.4": {Value: []byte{5, 6, 7, 8}}},
			result:   map[string]string{"l": "5.6.7.8"},
		},
		{
			oid: []int{4},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "l", Type: "gauge"}},
				Lookups: []*config.Lookup{{Labels: []string{"l"}, Labelname: "l", Oid: "1.2.3", Type: "InetAddressIPv6"}},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.2.3.4": {Value: []byte{5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}}},
			result:   map[string]string{"l": "0506:0708:090A:0B0C:0D0E:0F10:1112:1314"},
		},
		{
			oid: []int{4},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "l", Type: "gauge"}},
				Lookups: []*config.Lookup{{Labels: []string{"l"}, Labelname: "l", Oid: "1.2.3"}},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.2.3.4": {Value: []byte{5, 6, 7, 8}}},
			result:   map[string]string{"l": "0x05060708"},
		},
		{
			oid: []int{4},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "l", Type: "gauge"}},
				Lookups: []*config.Lookup{{Labelname: "l"}},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{},
		},
		{
			oid: []int{4},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "l", Type: "gauge"}},
				Lookups: []*config.Lookup{{Labels: []string{"l"}, Labelname: "l", Oid: "1.2.3"}},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": ""},
		},
		{
			oid:      []int{},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "gauge"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0"},
		},
		{
			oid:      []int{1, 255, 0, 0, 0, 16},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "PhysAddress48"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "01:FF:00:00:00:10"},
		},
		{
			oid:      []int{3, 65, 32, 255},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "OctetString"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0x4120FF"},
		},
		{
			oid:      []int{65, 32, 255},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "OctetString", FixedSize: 3}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0x4120FF"},
		},
		{
			oid:      []int{65, 32, 255},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "OctetString", Implied: true}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0x4120FF"},
		},
		{
			oid:      []int{2, 65, 32},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "DisplayString"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "A "},
		},
		{
			oid:      []int{65, 32},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "DisplayString", FixedSize: 2}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "A "},
		},
		{
			oid:      []int{65, 32},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "DisplayString", Implied: true}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "A "},
		},
		{
			oid:      []int{2, 0xff, 65},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "DisplayString"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "�A"},
		},
		{
			oid:      []int{0},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "EnumAsInfo", EnumValues: map[int]string{0: "foo", 1: "bar", 2: "baz"}}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "foo"},
		},
		{
			oid:      []int{3},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "EnumAsInfo", EnumValues: map[int]string{0: "foo", 1: "bar", 2: "baz"}}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "3"},
		},
		{
			oid: []int{3, 65, 32, 255},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "l", Type: "OctetString"}},
				Lookups: []*config.Lookup{{Labels: []string{"l"}, Labelname: "l", Oid: "1"}},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.3.65.32.255": {Value: "octet"}},
			result:   map[string]string{"l": "octet"},
		},
		{
			oid:      []int{192, 168, 1, 2},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "InetAddressIPv4"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "192.168.1.2"},
		},
		{
			oid:      []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "InetAddressIPv6"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0102:0304:0506:0708:090A:0B0C:0D0E:0F10"},
		},
		{
			oid:      []int{1, 4, 192, 168, 1, 2},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "InetAddress"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "192.168.1.2"},
		},
		{
			oid:      []int{2, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "InetAddress"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0102:0304:0506:0708:090A:0B0C:0D0E:0F10"},
		},
		{
			oid:      []int{1, 4, 192, 168, 1, 2, 2, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "a", Type: "InetAddress"}, {Labelname: "b", Type: "InetAddress"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"a": "192.168.1.2", "b": "0102:0304:0506:0708:090A:0B0C:0D0E:0F10"},
		},
		{
			oid:      []int{3, 5, 192, 168, 1, 2, 5},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "InetAddress"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0x0305C0A8010205"},
		},
		{
			oid:      []int{1, 192, 168, 1, 2},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "InetAddressMissingSize"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "192.168.1.2"},
		},
		{
			oid:      []int{2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "InetAddressMissingSize"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0102:0304:0506:0708:090A:0B0C:0D0E:0F10"},
		},
		{
			oid:      []int{1, 192, 168, 1, 2, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "a", Type: "InetAddressMissingSize"}, {Labelname: "b", Type: "InetAddressMissingSize"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"a": "192.168.1.2", "b": "0102:0304:0506:0708:090A:0B0C:0D0E:0F10"},
		},
		{
			oid:      []int{3, 192, 168, 1, 2, 5},
			metric:   config.Metric{Indexes: []*config.Index{{Labelname: "l", Type: "InetAddressMissingSize"}}},
			oidToPdu: map[string]gosnmp.SnmpPDU{},
			result:   map[string]string{"l": "0x03C0A8010205"},
		},
		{
			oid: []int{1, 1, 1, 1},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "a", Type: "gauge"}},
				Lookups: []*config.Lookup{
					{Labels: []string{"a"}, Labelname: "chainable_id", Oid: "1.1.1.2"},
					{Labels: []string{"chainable_id"}, Labelname: "targetlabel", Oid: "2.2.2"},
				},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{
				"1.1.1.1.1": {Value: "source_obj0"},
				"1.1.1.2.1": {Value: 42},
				"2.2.2.42":  {Value: "targetvalue"},
			},
			result: map[string]string{"a": "1", "chainable_id": "42", "targetlabel": "targetvalue"},
		},
		{
			oid: []int{1, 1, 1, 1},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "a", Type: "gauge"}},
				Lookups: []*config.Lookup{
					{Labels: []string{"a"}, Labelname: "chainable_id", Oid: "1.1.1.2"},
					{Labels: []string{"chainable_id"}, Labelname: "targetlabel", Oid: "2.2.2"},
				},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{
				"1.1.1.1.1": {Value: "source_obj0"},
				"1.1.1.2.1": {Value: uint(42)},
				"2.2.2.42":  {Value: "targetvalue"},
			},
			result: map[string]string{"a": "1", "chainable_id": "42", "targetlabel": "targetvalue"},
		},
		{
			oid: []int{1, 8, 1},
			metric: config.Metric{
				Indexes: []*config.Index{
					{Labelname: "lldpRemTimeMark", Type: "gauge"},
					{Labelname: "lldpRemLocalPortNum", Type: "gauge"},
					{Labelname: "lldpRemIndex", Type: "gauge"},
				},
				Lookups: []*config.Lookup{
					{Labels: []string{"lldpRemLocalPortNum"}, Labelname: "lldpLocPortId", Oid: "1.1.3", Type: "LldpPortId"},
				},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{
				"1.1.9.1.8.1": {Value: "hostname"},
				"1.1.2.8":     {Value: 3},
				"1.1.3.8":     {Value: []byte{4, 5, 6, 7, 8, 9}},
			},
			result: map[string]string{"lldpRemTimeMark": "1", "lldpRemLocalPortNum": "8", "lldpRemIndex": "1", "lldpLocPortId": "04:05:06:07:08:09"},
		},
		{
			oid: []int{1, 8, 1},
			metric: config.Metric{
				Indexes: []*config.Index{
					{Labelname: "lldpRemTimeMark", Type: "gauge"},
					{Labelname: "lldpRemLocalPortNum", Type: "gauge"},
					{Labelname: "lldpRemIndex", Type: "gauge"},
				},
				Lookups: []*config.Lookup{
					{Labels: []string{"lldpRemLocalPortNum"}, Labelname: "lldpLocPortId", Oid: "1.1.3", Type: "LldpPortId"},
				},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{
				"1.1.9.1.8.1": {Value: "hostname"},
				"1.1.2.8":     {Value: 4},
				"1.1.3.8":     {Value: []byte{1, 10, 0, 0, 1}},
			},
			result: map[string]string{"lldpRemTimeMark": "1", "lldpRemLocalPortNum": "8", "lldpRemIndex": "1", "lldpLocPortId": "0x010A000001"},
		},
		{
			oid: []int{1, 8, 1},
			metric: config.Metric{
				Indexes: []*config.Index{
					{Labelname: "lldpRemTimeMark", Type: "gauge"},
					{Labelname: "lldpRemLocalPortNum", Type: "gauge"},
					{Labelname: "lldpRemIndex", Type: "gauge"},
				},
				Lookups: []*config.Lookup{
					{Labels: []string{"lldpRemLocalPortNum"}, Labelname: "lldpLocPortId", Oid: "1.1.3", Type: "LldpPortId"},
				},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{
				"1.1.9.1.8.1": {Value: "hostname"},
				"1.1.3.8":     {Value: []byte("abc")},
			},
			result: map[string]string{"lldpRemTimeMark": "1", "lldpRemLocalPortNum": "8", "lldpRemIndex": "1", "lldpLocPortId": "0x616263"},
		},
		{
			oid: []int{2},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "idx", Type: "gauge"}},
				Lookups: []*config.Lookup{
					{
						Labels:     []string{"idx"},
						Labelname:  "poolType",
						Oid:        "1.2.3",
						Type:       "EnumAsInfo",
						EnumValues: map[int]string{1: "processorMemory", 2: "ioMemory", 3: "pciMemory"},
					},
				},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.2.3.2": {Value: 2}},
			result:   map[string]string{"idx": "2", "poolType": "ioMemory"},
		},
		{
			oid: []int{2},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "idx", Type: "gauge"}},
				Lookups: []*config.Lookup{
					{
						Labels:     []string{"idx"},
						Labelname:  "poolType",
						Oid:        "1.2.3",
						Type:       "EnumAsInfo",
						EnumValues: map[int]string{1: "processorMemory", 2: "ioMemory", 3: "pciMemory"},
					},
				},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.2.3.2": {Value: 99}},
			result:   map[string]string{"idx": "2", "poolType": "99"},
		},
		{
			oid: []int{2},
			metric: config.Metric{
				Indexes: []*config.Index{{Labelname: "idx", Type: "gauge"}},
				Lookups: []*config.Lookup{
					{
						Labels:     []string{"idx"},
						Labelname:  "poolType",
						Oid:        "1.2.3",
						Type:       "EnumAsInfo",
						EnumValues: map[int]string{1: "processorMemory", 2: "ioMemory", 3: "pciMemory"},
					},
					{Labelname: "idx"},
				},
			},
			oidToPdu: map[string]gosnmp.SnmpPDU{"1.2.3.2": {Value: 2}},
			result:   map[string]string{"poolType": "ioMemory"},
		},
	}
	for _, c := range cases {
		got := indexesToLabels(c.oid, &c.metric, c.oidToPdu, Metrics{})
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("indexesToLabels(%v, %v, %v): got %v, want %v", c.oid, c.metric, c.oidToPdu, got, c.result)
		}
	}
}

func TestFilterAllowedIndices(t *testing.T) {
	pdus := []gosnmp.SnmpPDU{
		{
			Name:  "1.3.6.1.2.1.2.2.1.8.1",
			Value: "2",
		},
		{
			Name:  "1.3.6.1.2.1.2.2.1.8.2",
			Value: "1",
		},
		{
			Name:  "1.3.6.1.2.1.2.2.1.8.3",
			Value: "1",
		},
		{
			Name:  "1.3.6.1.2.1.2.2.1.8.4",
			Value: "5",
		},
	}

	cases := []struct {
		filter      config.DynamicFilter
		allowedList []string
		result      []string
	}{
		{
			filter: config.DynamicFilter{
				Oid:     "1.3.6.1.2.1.2.2.1.8",
				Targets: []string{"1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.5"},
				Values:  []string{"1"},
			},
			result: []string{"2", "3"},
		},
		{
			filter: config.DynamicFilter{
				Oid:     "1.3.6.1.2.1.2.2.1.8",
				Targets: []string{"1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.5"},
				Values:  []string{"5"},
			},
			result: []string{"4"},
		},
	}
	for _, c := range cases {
		got := filterAllowedIndices(promslog.NewNopLogger(), c.filter, pdus, c.allowedList, Metrics{})
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("filterAllowedIndices(%v): got %v, want %v", c.filter, got, c.result)
		}
	}
}

func TestUpdateWalkConfig(t *testing.T) {
	cases := []struct {
		filter config.DynamicFilter
		result []string
	}{
		{
			filter: config.DynamicFilter{
				Oid:     "1.3.6.1.2.1.2.2.1.8",
				Targets: []string{"1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.5", "1.3.6.1.2.1.2.2.1.7"},
				Values:  []string{"1"},
			},
			result: []string{},
		},
		{
			filter: config.DynamicFilter{
				Oid:     "1.3.6.1.2.1.2.2.1.8",
				Targets: []string{"1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.21"},
				Values:  []string{"1"},
			},
			result: []string{"1.3.6.1.2.1.2.2.1.5", "1.3.6.1.2.1.2.2.1.7"},
		},
	}
	walkConfig := []string{"1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.5", "1.3.6.1.2.1.2.2.1.7"}
	for _, c := range cases {
		got := updateWalkConfig(walkConfig, c.filter, promslog.NewNopLogger())
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("updateWalkConfig(%v): got %v, want %v", c.filter, got, c.result)
		}
	}
}

func TestUpdateGetConfig(t *testing.T) {
	cases := []struct {
		filter config.DynamicFilter
		result []string
	}{
		{
			filter: config.DynamicFilter{
				Oid:     "1.3.6.1.2.1.2.2.1.8",
				Targets: []string{"1.3.6.1.2.1.2.2.1"},
				Values:  []string{"1"},
			},
			result: []string{},
		},
		{
			filter: config.DynamicFilter{
				Oid:     "1.3.6.1.2.1.2.2.1.8",
				Targets: []string{"1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.21"},
				Values:  []string{"1"},
			},
			result: []string{"1.3.6.1.2.1.2.2.1.5", "1.3.6.1.2.1.2.2.1.7"},
		},
	}
	getConfig := []string{"1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.5", "1.3.6.1.2.1.2.2.1.7"}
	for _, c := range cases {
		got := updateGetConfig(getConfig, c.filter, promslog.NewNopLogger())
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("updateGetConfig(%v): got %v, want %v", c.filter, got, c.result)
		}
	}
}

func TestAddAllowedIndices(t *testing.T) {
	cases := []struct {
		filter config.DynamicFilter
		result []string
	}{
		{
			filter: config.DynamicFilter{
				Oid:     "1.3.6.1.2.1.2.2.1.8",
				Targets: []string{"1.3.6.1.2.1.2.2.1"},
				Values:  []string{"1"},
			},
			result: []string{"1.3.6.1.2.1.31.1.1.1.10", "1.3.6.1.2.1.31.1.1.1.11", "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.2.2.1.3"},
		},
		{
			filter: config.DynamicFilter{
				Oid:     "1.3.6.1.2.1.2.2.1.8",
				Targets: []string{"1.3.6.1.2.1.2.2.1.3", "1.3.6.1.2.1.2.2.1.21"},
				Values:  []string{"1"},
			},
			result: []string{"1.3.6.1.2.1.31.1.1.1.10", "1.3.6.1.2.1.31.1.1.1.11", "1.3.6.1.2.1.2.2.1.3.2", "1.3.6.1.2.1.2.2.1.3.3", "1.3.6.1.2.1.2.2.1.21.2", "1.3.6.1.2.1.2.2.1.21.3"},
		},
	}
	allowedList := []string{"2", "3"}
	newCfg := []string{"1.3.6.1.2.1.31.1.1.1.10", "1.3.6.1.2.1.31.1.1.1.11"}
	for _, c := range cases {
		got := addAllowedIndices(c.filter, allowedList, promslog.NewNopLogger(), newCfg)
		if !reflect.DeepEqual(got, c.result) {
			t.Errorf("addAllowedIndices(%v): got %v, want %v", c.filter, got, c.result)
		}
	}
}

func TestScrapeTarget(t *testing.T) {
	cases := []struct {
		name          string
		module        *config.Module
		getResponse   map[string]gosnmp.SnmpPDU
		walkResponses map[string][]gosnmp.SnmpPDU
		expectPdus    []gosnmp.SnmpPDU
		getCall       []string
		walkCall      []string
	}{
		{
			name: "basic",
			module: &config.Module{
				Get:  []string{"1.3.6.1.2.1.1.1.0"},
				Walk: []string{"1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.31.1.1.1.18"},
			},
			getResponse: map[string]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"}, // sysDescr
			},
			walkResponses: map[string][]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.2.2.1.2": {
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.1", Value: "lo"},
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.2", Value: "Intel Corporation 82540EM Gigabit Ethernet Controller"},
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.3", Value: "Intel Corporation 82540EM Gigabit Ethernet Controller"},
				},
				"1.3.6.1.2.1.31.1.1.1.18": {
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.1", Value: "lo"},
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.2", Value: "eth0"},
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.3", Value: "swp1"},
				},
			},
			expectPdus: []gosnmp.SnmpPDU{
				{Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.1", Value: "lo"},
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.2", Value: "Intel Corporation 82540EM Gigabit Ethernet Controller"},
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.3", Value: "Intel Corporation 82540EM Gigabit Ethernet Controller"},
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.1", Value: "lo"},
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.2", Value: "eth0"},
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.3", Value: "swp1"},
			},
			getCall:  []string{"1.3.6.1.2.1.1.1.0"},
			walkCall: []string{"1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.31.1.1.1.18"},
		},
		{
			name: "dynamic filter",
			module: &config.Module{
				Get:  []string{},
				Walk: []string{"1.3.6.1.2.1.31.1.1.1.18"},
				Filters: []config.DynamicFilter{
					{
						Oid: "1.3.6.1.2.1.2.2.1.2",
						Targets: []string{
							"1.3.6.1.2.1.31.1.1.1.18",
						},
						Values: []string{"Intel Corporation 82540EM Gigabit Ethernet Controller"},
					},
				},
			},
			getResponse: map[string]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.31.1.1.1.18.2": {Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.2", Value: "eth0"},
				"1.3.6.1.2.1.31.1.1.1.18.3": {Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.3", Value: "swp1"},
			},
			walkResponses: map[string][]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.2.2.1.2": {
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.1", Value: "lo"},
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.2", Value: "Intel Corporation 82540EM Gigabit Ethernet Controller"},
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.3", Value: "Intel Corporation 82540EM Gigabit Ethernet Controller"},
				},
			},
			expectPdus: []gosnmp.SnmpPDU{
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.2", Value: "eth0"},
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.3", Value: "swp1"},
			},
			getCall:  []string{"1.3.6.1.2.1.31.1.1.1.18.2", "1.3.6.1.2.1.31.1.1.1.18.3"},
			walkCall: []string{"1.3.6.1.2.1.2.2.1.2"},
		},
		{
			// Two dynamic filters targeting the same OID should be ANDed
			// together: only indices that satisfy both filters should be
			// kept, instead of the second filter discarding the first's
			// results.
			name: "dynamic filter intersection",
			module: &config.Module{
				Get:  []string{},
				Walk: []string{"1.3.6.1.2.1.31.1.1.1.18"},
				Filters: []config.DynamicFilter{
					{
						Oid: "1.3.6.1.2.1.2.2.1.2",
						Targets: []string{
							"1.3.6.1.2.1.31.1.1.1.18",
						},
						Values: []string{"Intel Corporation 82540EM Gigabit Ethernet Controller"},
					},
					{
						Oid: "1.3.6.1.2.1.2.2.1.7",
						Targets: []string{
							"1.3.6.1.2.1.31.1.1.1.18",
						},
						Values: []string{"1"},
					},
				},
			},
			getResponse: map[string]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.31.1.1.1.18.2": {Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.2", Value: "eth0"},
			},
			walkResponses: map[string][]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.2.2.1.2": {
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.1", Value: "lo"},
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.2", Value: "Intel Corporation 82540EM Gigabit Ethernet Controller"},
					{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.2.2.1.2.3", Value: "Intel Corporation 82540EM Gigabit Ethernet Controller"},
				},
				"1.3.6.1.2.1.2.2.1.7": {
					{Name: ".1.3.6.1.2.1.2.2.1.7.1", Value: 1},
					{Name: ".1.3.6.1.2.1.2.2.1.7.2", Value: 1},
					{Name: ".1.3.6.1.2.1.2.2.1.7.3", Value: 2},
				},
			},
			expectPdus: []gosnmp.SnmpPDU{
				{Type: gosnmp.OctetString, Name: ".1.3.6.1.2.1.31.1.1.1.18.2", Value: "eth0"},
			},
			getCall:  []string{"1.3.6.1.2.1.31.1.1.1.18.2"},
			walkCall: []string{"1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.2.2.1.7"},
		},
		{
			name: "filter NoSuchObject",
			module: &config.Module{
				Get: []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0"},
			},
			getResponse: map[string]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
				"1.3.6.1.2.1.1.2.0": {Type: gosnmp.NoSuchObject, Name: "1.3.6.1.2.1.1.2.0", Value: nil},
			},
			expectPdus: []gosnmp.SnmpPDU{
				{Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
			},
			getCall:  []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0"},
			walkCall: []string{},
		},
		{
			name: "filter NoSuchInstance",
			module: &config.Module{
				Get: []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"},
			},
			getResponse: map[string]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
				"1.3.6.1.2.1.1.3.0": {Type: gosnmp.NoSuchInstance, Name: "1.3.6.1.2.1.1.3.0", Value: nil},
			},
			expectPdus: []gosnmp.SnmpPDU{
				{Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
			},
			getCall:  []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"},
			walkCall: []string{},
		},
		{
			name: "filter EndOfMibView",
			module: &config.Module{
				Get: []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.4.0"},
			},
			getResponse: map[string]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
				"1.3.6.1.2.1.1.4.0": {Type: gosnmp.EndOfMibView, Name: "1.3.6.1.2.1.1.4.0", Value: nil},
			},
			expectPdus: []gosnmp.SnmpPDU{
				{Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
			},
			getCall:  []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.4.0"},
			walkCall: []string{},
		},
		{
			name: "filter all exception types",
			module: &config.Module{
				Get: []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.4.0"},
			},
			getResponse: map[string]gosnmp.SnmpPDU{
				"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
				"1.3.6.1.2.1.1.2.0": {Type: gosnmp.NoSuchObject, Name: "1.3.6.1.2.1.1.2.0", Value: nil},
				"1.3.6.1.2.1.1.3.0": {Type: gosnmp.NoSuchInstance, Name: "1.3.6.1.2.1.1.3.0", Value: nil},
				"1.3.6.1.2.1.1.4.0": {Type: gosnmp.EndOfMibView, Name: "1.3.6.1.2.1.1.4.0", Value: nil},
			},
			expectPdus: []gosnmp.SnmpPDU{
				{Type: gosnmp.OctetString, Name: "1.3.6.1.2.1.1.1.0", Value: "Test Device"},
			},
			getCall:  []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.4.0"},
			walkCall: []string{},
		},
	}

	auth := &config.Auth{Version: 2}
	for _, c := range cases {
		tt := c
		t.Run(tt.name, func(t *testing.T) {
			mock := scraper.NewMockSNMPScraper(tt.getResponse, tt.walkResponses)
			results, err := ScrapeTarget(mock, "someTarget", auth, tt.module, promslog.NewNopLogger(), Metrics{})
			if err != nil {
				t.Errorf("ScrapeTarget returned an error: %v", err)
			}
			if !reflect.DeepEqual(mock.CallGet(), tt.getCall) {
				t.Errorf("Expected get call %v, got %v", tt.getCall, mock.CallGet())
			}
			if !reflect.DeepEqual(mock.CallWalk(), tt.walkCall) {
				t.Errorf("Expected walk call %v, got %v", tt.walkCall, mock.CallWalk())
			}
			expectedPdusLen := len(tt.expectPdus)
			if len(results.PDUs) != expectedPdusLen {
				t.Fatalf("Expected %d PDUs, got %d", expectedPdusLen, len(results.PDUs))
			}

			for i, pdu := range tt.expectPdus {
				if !reflect.DeepEqual(pdu, results.PDUs[i]) {
					t.Errorf("Expected %v, got %v", pdu, results.PDUs[i])
				}
			}
		})
	}
}
