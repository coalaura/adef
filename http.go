package main

import (
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
)

type encodingKind int

const (
	identityEncoding encodingKind = iota
	deflateEncoding
	gzipEncoding
	brotliEncoding
)

type encodingPreferences struct {
	brotli   int
	gzip     int
	deflate  int
	identity int
	wildcard int
}

type encodingCandidate struct {
	kind           encodingKind
	explicit       int
	allowedDefault bool
}

func payloadHandler(size uint64) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Vary", "Accept-Encoding")
		response.Header().Set("Cache-Control", "no-store")

		kind, acceptable := selectEncoding(request.Header.Values("Accept-Encoding"))

		if !acceptable {
			http.Error(response, "No supported content encoding", http.StatusNotAcceptable)

			return
		}

		// Identity is sent raw, so cap its transfer instead of moving 10 GiB.
		responseSize := size

		if kind == identityEncoding {
			responseSize = min(size, identityPayloadSize)
		}

		response.Header().Set("Content-Type", "text/html; charset=utf-8")

		var (
			body   []byte
			length uint64
			err    error
		)

		switch kind {
		case brotliEncoding:
			response.Header().Set("Content-Encoding", "br")
			length = brotliEncodedSize(responseSize)
		case gzipEncoding:
			response.Header().Set("Content-Encoding", "gzip")
			body, err = gzipPayload.get(responseSize, buildGzipPayload)
			length = uint64(len(body))
		case deflateEncoding:
			response.Header().Set("Content-Encoding", "deflate")
			body, err = deflatePayload.get(responseSize, buildZlibPayload)
			length = uint64(len(body))
		default:
			length = responseSize
		}

		if err != nil {
			log.Printf("build %d response: %v", kind, err)
			http.Error(response, "Encoding failed", http.StatusInternalServerError)

			return
		}

		response.Header().Set("Content-Length", strconv.FormatUint(length, 10))

		if request.Method == http.MethodHead {
			return
		}

		switch kind {
		case brotliEncoding:
			err = writeBrotliPayload(response, responseSize)
		case gzipEncoding, deflateEncoding:
			_, err = response.Write(body)
		default:
			_, err = io.Copy(response, newPayloadReader(responseSize))
		}

		if err != nil {
			log.Printf("write %d response: %v", kind, err)
		}
	}
}

func selectEncoding(headers []string) (encodingKind, bool) {
	preferences := parseAcceptEncoding(headers)

	candidates := [...]encodingCandidate{
		{brotliEncoding, preferences.brotli, false},
		{gzipEncoding, preferences.gzip, false},
		{deflateEncoding, preferences.deflate, false},
		{identityEncoding, preferences.identity, true},
	}

	selected := -1
	bestQuality := 0

	for _, candidate := range candidates {
		quality := effectiveQuality(candidate.explicit, preferences.wildcard, candidate.allowedDefault)

		// A strict comparison keeps the first candidate on equal quality.
		if quality > bestQuality {
			selected = int(candidate.kind)
			bestQuality = quality
		}
	}

	return encodingKind(selected), selected >= 0
}

func parseAcceptEncoding(headers []string) encodingPreferences {
	preferences := encodingPreferences{
		brotli:   -1,
		gzip:     -1,
		deflate:  -1,
		identity: -1,
		wildcard: -1,
	}

	for _, header := range headers {
		for entry := range strings.SplitSeq(header, ",") {
			encoding, parameters, hasParameters := strings.Cut(entry, ";")
			encoding = strings.TrimSpace(encoding)

			quality := 1000

			if hasParameters {
				quality = encodingQuality(parameters)
			}

			switch {
			case strings.EqualFold(encoding, "br"):
				preferences.brotli = max(preferences.brotli, quality)
			case strings.EqualFold(encoding, "gzip"):
				preferences.gzip = max(preferences.gzip, quality)
			case strings.EqualFold(encoding, "deflate"):
				preferences.deflate = max(preferences.deflate, quality)
			case strings.EqualFold(encoding, "identity"):
				preferences.identity = max(preferences.identity, quality)
			case encoding == "*":
				preferences.wildcard = max(preferences.wildcard, quality)
			}
		}
	}

	return preferences
}

func effectiveQuality(explicit int, wildcard int, allowedDefault bool) int {
	if explicit >= 0 {
		return explicit
	}

	if wildcard >= 0 {
		return wildcard
	}

	if allowedDefault {
		// Identity is acceptable without being named, but it is only the
		// fallback: any explicitly or wildcard-negotiated encoding outranks it.
		return 1
	}

	return -1
}

func encodingQuality(parameters string) int {
	name, value, found := strings.Cut(parameters, "=")
	if !found || !strings.EqualFold(strings.TrimSpace(name), "q") {
		return 0
	}

	value = strings.TrimSpace(value)

	if len(value) == 0 || len(value) > 5 || (value[0] != '0' && value[0] != '1') {
		return 0
	}

	quality := int(value[0]-'0') * 1000

	if len(value) == 1 {
		return quality
	}

	if value[1] != '.' {
		return 0
	}

	place := 100

	for index := 2; index < len(value); index++ {
		digit := value[index]
		if digit < '0' || digit > '9' || (value[0] == '1' && digit != '0') {
			return 0
		}

		quality += int(digit-'0') * place
		place /= 10
	}

	return quality
}
