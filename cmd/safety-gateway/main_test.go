package main

import (
	"reflect"
	"testing"
)

func TestSplitList(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", []string{}},
		{"key-one", []string{"key-one"}},
		{" key-one, key-two ,, key-one ", []string{"key-one", "key-two"}},
		{"a,b,c", []string{"a", "b", "c"}},
	}
	for _, tc := range cases {
		if got := splitList(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitList(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
}
