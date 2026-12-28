package svglogo

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// maxBytes is the largest SVG accepted.
const maxBytes = 64 << 10

// The stroke attributes whose numbers are lengths (lengthAttribute).
const (
	strokeWidth      = "stroke-width"
	strokeDasharray  = "stroke-dasharray"
	strokeDashoffset = "stroke-dashoffset"
)

var number = regexp.MustCompile(`[-+]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?`)
var localPaint = regexp.MustCompile(`^url\(#[a-zA-Z_][a-zA-Z0-9._-]*\)$`)

func staticElement(name string) bool {
	switch name {
	case "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "title", "desc", "defs", "linearGradient", "radialGradient", "stop":
		return true
	}
	return false
}

func staticAttribute(a xml.Attr) bool {
	if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
		return true
	}
	if a.Name.Space != "" {
		return false
	}
	switch a.Name.Local {
	case "id", "version", "viewBox", "width", "height", "preserveAspectRatio", "d", "points",
		"x", "y", "rx", "ry", "r", "cx", "cy", "x1", "x2", "y1", "y2", "fx", "fy", "offset",
		"fill", "fill-opacity", "fill-rule", "opacity", "stroke", strokeWidth, "stroke-opacity",
		"stroke-linecap", "stroke-linejoin", "stroke-miterlimit", strokeDasharray, strokeDashoffset,
		"stop-color", "stop-opacity", "gradientUnits", "spreadMethod", "transform", "gradientTransform":
		return !strings.Contains(strings.ToLower(a.Value), "url(") || localPaint.MatchString(a.Value)
	}
	return false
}

func geometryAttribute(name string) bool {
	switch name {
	case "viewBox", "width", "height", "d", "points", "x", "y", "rx", "ry", "r", "cx", "cy", "x1", "x2", "y1", "y2", "fx", "fy", "offset",
		"fill-opacity", "opacity", strokeWidth, "stroke-opacity", "stroke-miterlimit", strokeDasharray, strokeDashoffset, "stop-opacity", "transform", "gradientTransform":
		return true
	}
	return false
}

// lengthAttribute is whether name's numbers are coordinates or lengths
// in user units, which reachFactor bounds relative to the viewBox.
// A transform's are bounded by what it draws (boundedScanner) instead,
// since an angle or a scale factor isn't a length; nor are an opacity,
// a gradient offset or a miter limit.
func lengthAttribute(name string) bool {
	switch name {
	case "width", "height", "d", "points", "x", "y", "rx", "ry", "r", "cx", "cy", "x1", "x2", "y1", "y2", "fx", "fy",
		strokeWidth, strokeDasharray, strokeDashoffset:
		return true
	}
	return false
}

// viewportReach is the reach of the root element's viewBox, or of its
// width and height when it has none, as oksvg sizes the logo.
func viewportReach(attrs []xml.Attr) float64 {
	var width, height float64
	for _, a := range attrs {
		values := number.FindAllString(a.Value, -1)
		switch a.Name.Local {
		case "viewBox":
			if len(values) == 4 {
				x, _ := strconv.ParseFloat(values[0], 64)
				y, _ := strconv.ParseFloat(values[1], 64)
				w, _ := strconv.ParseFloat(values[2], 64)
				h, _ := strconv.ParseFloat(values[3], 64)
				return max(math.Abs(x)+math.Abs(w), math.Abs(y)+math.Abs(h))
			}
		case "width":
			if len(values) == 1 {
				width, _ = strconv.ParseFloat(values[0], 64)
			}
		case "height":
			if len(values) == 1 {
				height, _ = strconv.ParseFloat(values[0], 64)
			}
		}
	}
	return max(math.Abs(width), math.Abs(height))
}

type limits struct {
	depth, elements, numbers int
	reach                    float64
}

func (s *limits) start(el xml.StartElement) error {
	if s.depth == 0 && (s.elements != 0 || el.Name.Local != "svg") {
		return errors.New("svglogo: expected one SVG root")
	}
	s.depth++
	s.elements++
	if s.depth > 24 || s.elements > 512 || (el.Name.Space != "" && el.Name.Space != "http://www.w3.org/2000/svg") || !staticElement(el.Name.Local) {
		return errors.New("svglogo: unsupported SVG logo element or complexity")
	}
	root := s.depth == 1
	if root {
		s.reach = viewportReach(el.Attr)
	}
	for _, a := range el.Attr {
		if !staticAttribute(a) {
			return errors.New("svglogo: unsupported SVG logo attribute")
		}
		if !geometryAttribute(a.Name.Local) {
			continue
		}
		// The root's width and height size the logo when it has no
		// viewBox and are its display size when it has: not lengths in
		// its units.
		displaySize := root && (a.Name.Local == "width" || a.Name.Local == "height")
		relative := lengthAttribute(a.Name.Local) && !displaySize
		for _, m := range number.FindAllStringIndex(a.Value, -1) {
			n, err := strconv.ParseFloat(a.Value[m[0]:m[1]], 64)
			s.numbers++
			if err != nil || math.Abs(n) > maxMagnitude || s.numbers > 8192 {
				return errGeometry
			}
			if !relative {
				continue
			}
			// A percentage is of the viewport, so it's bounded in its
			// own unit.
			limit := reachFactor * s.reach
			if m[1] < len(a.Value) && a.Value[m[1]] == '%' {
				limit = reachFactor * 100
			}
			if math.Abs(n) > limit {
				return errGeometry
			}
			if a.Name.Local == strokeDasharray && n != 0 && n < s.reach/minDashFraction {
				return errDashes
			}
		}
	}
	return nil
}

func validate(data []byte) error {
	if len(data) == 0 || len(data) > maxBytes {
		return errors.New("svglogo: SVG logo exceeds size limit")
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var seen limits
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch el := token.(type) {
		case xml.StartElement:
			if err := seen.start(el); err != nil {
				return err
			}
		case xml.EndElement:
			seen.depth--
		case xml.ProcInst:
			if el.Target != "xml" || seen.elements != 0 {
				return errors.New("svglogo: unsupported SVG processing instruction")
			}
		case xml.Directive:
			return errors.New("svglogo: SVG declarations are unsupported")
		case xml.CharData:
			if seen.depth == 0 && len(bytes.TrimSpace(el)) != 0 {
				return errors.New("svglogo: content outside SVG")
			}
		}
	}
	if seen.elements == 0 || seen.depth != 0 {
		return errors.New("svglogo: incomplete SVG logo")
	}
	return nil
}
