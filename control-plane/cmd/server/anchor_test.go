package main

// Tests for the anchor-sink and SIEM wiring.
//
// The point of these tests is the failure modes: a misconfigured sink must
// stop the server from starting rather than silently dropping the anchors,
// because a control plane that computes Merkle roots and exports nothing
// looks exactly like one that is working.

import (
	"context"
	"testing"
)

func TestBuildAnchorSink_NoneIsTheDefault(t *testing.T) {
	sink, err := buildAnchorSink(context.Background(), &Config{})
	if err != nil {
		t.Fatalf("build sink: %v", err)
	}
	if sink == nil {
		t.Fatal("a sink must always be returned")
	}
}

func TestBuildAnchorSink_UnknownSinkIsRejected(t *testing.T) {
	if _, err := buildAnchorSink(context.Background(), &Config{AnchorSink: "gcs"}); err == nil {
		t.Fatal("expected an error for an unknown sink")
	}
}

func TestBuildAnchorSink_S3RequiresABucket(t *testing.T) {
	if _, err := buildAnchorSink(context.Background(), &Config{AnchorSink: "s3"}); err == nil {
		t.Fatal("expected an error when no bucket is configured")
	}
}

func TestBuildAnchorSink_S3RejectsANonPositiveRetention(t *testing.T) {
	_, err := buildAnchorSink(context.Background(), &Config{
		AnchorSink:      "s3",
		S3Bucket:        "audit-anchors",
		S3RetentionDays: 0,
	})
	if err == nil {
		t.Fatal("expected an error for a non-positive retention")
	}
}

func TestBuildAnchorSink_S3BuildsWithoutTouchingTheNetwork(t *testing.T) {
	// Constructing the sink must not require the bucket to exist: the
	// server starts and the first anchor fails loudly if it is wrong.
	sink, err := buildAnchorSink(context.Background(), &Config{
		AnchorSink:      "s3",
		S3Bucket:        "audit-anchors",
		S3Region:        "us-east-1",
		S3RetentionDays: 30,
	})
	if err != nil {
		t.Fatalf("build sink: %v", err)
	}
	if sink == nil {
		t.Fatal("expected a sink")
	}
}

func TestBuildSIEMExporter_WithoutAURLThereIsNoExporter(t *testing.T) {
	exporter, err := buildSIEMExporter(&Config{})
	if err != nil {
		t.Fatalf("build exporter: %v", err)
	}
	if exporter != nil {
		t.Fatal("expected no exporter when no URL is configured")
	}
}

func TestBuildSIEMExporter_UnknownFormatIsRejected(t *testing.T) {
	if _, err := buildSIEMExporter(&Config{SIEMURL: "https://siem.example/events"}); err != nil {
		t.Fatalf("the default format must be accepted: %v", err)
	}
	if _, err := buildSIEMExporter(&Config{
		SIEMURL:    "https://siem.example/events",
		SIEMFormat: "xml",
	}); err == nil {
		t.Fatal("expected an error for an unknown format")
	}
}

func TestBuildSIEMExporter_BuildsAnExporter(t *testing.T) {
	exporter, err := buildSIEMExporter(&Config{
		SIEMURL:    "https://siem.example/events",
		SIEMFormat: "json",
		SIEMToken:  "token",
	})
	if err != nil {
		t.Fatalf("build exporter: %v", err)
	}
	if exporter == nil {
		t.Fatal("expected an exporter")
	}
}
