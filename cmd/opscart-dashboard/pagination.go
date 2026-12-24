package main

import "strconv"

// pageSizes are the row counts paginated views offer. A request for any other
// size falls back to the view's default, so a URL cannot ask for an unbounded
// page.
var pageSizes = [...]int{10, 25, 50, 100}

// pager is the footer shared by paginated views (templates/pager.html).
// From and To are the visible range within Total matching rows.
type pager struct {
	From, To, Total, Page, Pages int
	Noun                         string // singular, for "of 12 resources"
	Label                        string // accessible name of the navigation
	Filtered                     bool

	FirstHref, PrevHref, NextHref, LastHref string
	Numbers                                 []pageNumber
	Sizes                                   []pageNumber
}

// pageNumber is one numbered link. A zero N marks skipped pages.
type pageNumber struct {
	N       int
	Href    string
	Current bool
}

// parsePageSize accepts exactly the offered sizes.
func parsePageSize(raw string, fallback int) int {
	for _, size := range pageSizes {
		if raw == strconv.Itoa(size) {
			return size
		}
	}
	return fallback
}

// newPager clamps page to the last page of total rows. pageHref and sizeHref
// build the links; a size link is expected to return to the first page.
func newPager(total, page, size int, pageHref, sizeHref func(int) string) pager {
	pages := max((total+size-1)/size, 1)
	page = min(max(page, 1), pages)
	p := pager{Total: total, Page: page, Pages: pages}
	if total > 0 {
		p.From = (page-1)*size + 1
		p.To = min(page*size, total)
	}
	if page > 1 {
		p.FirstHref, p.PrevHref = pageHref(1), pageHref(page-1)
	}
	if page < pages {
		p.NextHref, p.LastHref = pageHref(page+1), pageHref(pages)
	}
	for _, n := range pageWindow(page, pages) {
		link := pageNumber{N: n, Current: n == page}
		if n > 0 && n != page {
			link.Href = pageHref(n)
		}
		p.Numbers = append(p.Numbers, link)
	}
	for _, n := range pageSizes {
		p.Sizes = append(p.Sizes, pageNumber{N: n, Href: sizeHref(n), Current: n == size})
	}
	return p
}

// pageWindow lists the first and last pages and those within two of the
// current page; 0 stands for a gap of two or more pages.
func pageWindow(page, pages int) []int {
	const near = 2
	from, to := max(page-near, 1), min(page+near, pages)
	var out []int
	if from > 1 {
		out = append(out, 1)
	}
	switch {
	case from == 3:
		out = append(out, 2)
	case from > 3:
		out = append(out, 0)
	}
	for n := from; n <= to; n++ {
		out = append(out, n)
	}
	switch {
	case to == pages-2:
		out = append(out, pages-1)
	case to < pages-2:
		out = append(out, 0)
	}
	if to < pages {
		out = append(out, pages)
	}
	return out
}
