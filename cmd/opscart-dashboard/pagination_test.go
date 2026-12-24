package main

import (
	"fmt"
	"reflect"
	"strconv"
	"testing"
)

func TestPageWindow(t *testing.T) {
	for _, tc := range []struct {
		page, pages int
		want        []int
	}{
		{1, 1, []int{1}},
		{1, 2, []int{1, 2}},
		{1, 5, []int{1, 2, 3, 4, 5}}, // a single skipped page is listed, not hidden
		{1, 37, []int{1, 2, 3, 0, 37}},
		{5, 37, []int{1, 2, 3, 4, 5, 6, 7, 0, 37}},
		{6, 37, []int{1, 0, 4, 5, 6, 7, 8, 0, 37}},
		{33, 37, []int{1, 0, 31, 32, 33, 34, 35, 36, 37}},
		{37, 37, []int{1, 0, 35, 36, 37}},
	} {
		if got := pageWindow(tc.page, tc.pages); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("pageWindow(%d, %d) = %v, want %v", tc.page, tc.pages, got, tc.want)
		}
	}
}

func TestPagerRangesAndClamping(t *testing.T) {
	href := func(n int) string { return "p" + strconv.Itoa(n) }
	for _, tc := range []struct {
		total, page, size    int
		from, to, shown, end int
		prev, next           string
	}{
		{362, 1, 25, 1, 25, 1, 15, "", "p2"},
		{362, 15, 25, 351, 362, 15, 15, "p14", ""},
		{362, 99, 25, 351, 362, 15, 15, "p14", ""},
		{362, -4, 100, 1, 100, 1, 4, "", "p2"},
		{100, 2, 50, 51, 100, 2, 2, "p1", ""},
		{0, 7, 10, 0, 0, 1, 1, "", ""},
	} {
		t.Run(fmt.Sprintf("%d of %d by %d", tc.page, tc.total, tc.size), func(t *testing.T) {
			p := newPager(tc.total, tc.page, tc.size, href, href)
			if p.From != tc.from || p.To != tc.to || p.Page != tc.shown || p.Pages != tc.end || p.PrevHref != tc.prev || p.NextHref != tc.next {
				t.Fatalf("pager = %+v", p)
			}
			if (p.FirstHref == "") != (tc.prev == "") || (p.LastHref == "") != (tc.next == "") {
				t.Fatalf("first and last links disagree with previous and next: %+v", p)
			}
		})
	}
}
