// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestS3PromoteUploadWithMultipartETag(t *testing.T) {
	const (
		id         = "d442a4e7-5f8c-4789-a4e0-f02105c82bca"
		sourceETag = `"6d896a6b17a64e85524db38e42bd6176-2"`
		copyETag   = `"381ffe9c98716081583fcb1c03e1e9cb"`
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/bucket/uploads/"+id:
			w.Header().Set("ETag", sourceETag)
			w.Header().Set("Content-Length", "9437184")
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source-If-Match") != sourceETag:
			w.WriteHeader(http.StatusPreconditionFailed)
		case r.Method == http.MethodPut && q.Has("partNumber"):
			_, _ = io.WriteString(w, "<CopyPartResult><ETag>"+copyETag+"</ETag></CopyPartResult>")
		case r.Method == http.MethodPut:
			// CopyObject repacks the same bytes as a single part.
			_, _ = io.WriteString(w, "<CopyObjectResult><ETag>"+copyETag+"</ETag></CopyObjectResult>")
		case r.Method == http.MethodPost && q.Has("uploads"):
			_, _ = io.WriteString(w, "<InitiateMultipartUploadResult><UploadId>copy</UploadId></InitiateMultipartUploadResult>")
		case r.Method == http.MethodPost && q.Has("uploadId"):
			_, _ = io.WriteString(w, "<CompleteMultipartUploadResult><ETag>"+copyETag+"</ETag></CompleteMultipartUploadResult>")
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected S3 request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)

	store, err := NewS3BlobStore(StorageConfig{
		Endpoint: server.URL, Region: "us-east-1", Bucket: "bucket", AccessKey: "access", SecretKey: "secret", ForcePathStyle: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.PromoteUpload(t.Context(), id, strings.Repeat("ab", 32), sourceETag, nil); err != nil {
		t.Fatalf("promote multipart upload: %v", err)
	}
}
