package outbound

import (
	"net/http"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/quic-go/http3"
)

// h3Transport 把 metacubex/quic-go 的 *http3.Transport 适配成标准库的 http.RoundTripper。
//
// fork 的 http3 用的是 github.com/metacubex/http（net/http 的 fork）的 Request/Response，
// 与标准库类型不兼容（RoundTrip 签名对不上），所以在边界上做一次字段级转换。
// 只覆盖 SiphonGe 实际用到的字段：xhttp 只看 StatusCode / Status / Header / Body / ContentLength。
// URL、Header、Body、context 都是两边的公共底层类型（net/url、map[string][]string、
// io.ReadCloser、context），直接复用，不做拷贝。
type h3Transport struct {
	t *http3.Transport
}

func (h *h3Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	mreq := &mhttp.Request{
		Method:           req.Method,
		URL:              req.URL,
		Proto:            req.Proto,
		ProtoMajor:       req.ProtoMajor,
		ProtoMinor:       req.ProtoMinor,
		Header:           mhttp.Header(req.Header),
		Body:             req.Body,
		ContentLength:    req.ContentLength,
		TransferEncoding: req.TransferEncoding,
		Close:            req.Close,
		Host:             req.Host,
		Trailer:          mhttp.Header(req.Trailer),
	}
	mreq = mreq.WithContext(req.Context())

	mresp, err := h.t.RoundTrip(mreq)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		Status:           mresp.Status,
		StatusCode:       mresp.StatusCode,
		Proto:            mresp.Proto,
		ProtoMajor:       mresp.ProtoMajor,
		ProtoMinor:       mresp.ProtoMinor,
		Header:           http.Header(mresp.Header),
		Body:             mresp.Body,
		ContentLength:    mresp.ContentLength,
		TransferEncoding: mresp.TransferEncoding,
		Close:            mresp.Close,
		Trailer:          http.Header(mresp.Trailer),
		Uncompressed:     mresp.Uncompressed,
		Request:          req,
	}, nil
}

// Close / CloseIdleConnections 透传：xhttp 池回收条目时靠这两个接口收口连接。
func (h *h3Transport) Close() error          { return h.t.Close() }
func (h *h3Transport) CloseIdleConnections() { h.t.CloseIdleConnections() }
