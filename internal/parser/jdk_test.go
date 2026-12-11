package parser

import (
	"slices"
	"strings"
	"testing"
)

func TestParseJDKRelease(t *testing.T) {
	tests := []struct {
		name        string
		content     string
		wantVer     string
		wantImp     string
		wantImpVer  string
		wantModules []string
		wantErr     bool
	}{
		{
			name:        "corretto 17 with runtime build, implementor version, and modules",
			content:     "IMPLEMENTOR=\"Amazon.com Inc.\"\nIMPLEMENTOR_VERSION=\"Corretto-17.0.13.11.1\"\nJAVA_RUNTIME_VERSION=\"17.0.13+11-LTS\"\nJAVA_VERSION=\"17.0.13\"\nMODULES=\"java.base java.logging java.net.http\"\n",
			wantVer:     "17.0.13+11",
			wantImp:     "Amazon.com Inc.",
			wantImpVer:  "Corretto-17.0.13.11.1",
			wantModules: []string{"java.base", "java.logging", "java.net.http"},
		},
		{
			name:    "temurin 21 without runtime version",
			content: "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"21.0.5\"\n",
			wantVer: "21.0.5",
			wantImp: "Eclipse Adoptium",
		},
		{
			name:    "ubuntu runtime version suffix stripped",
			content: "JAVA_VERSION=\"21.0.5\"\nJAVA_RUNTIME_VERSION=\"21.0.5+11-Ubuntu-1ubuntu124.04\"\n",
			wantVer: "21.0.5+11",
		},
		{
			name:    "legacy jdk 8 update format",
			content: "IMPLEMENTOR=\"Oracle Corporation\"\nJAVA_VERSION=\"1.8.0_432\"\nJAVA_RUNTIME_VERSION=\"1.8.0_432-b06\"\n",
			wantVer: "8.0.432+6",
			wantImp: "Oracle Corporation",
		},
		{
			name:    "jep 322 early-access with optional suffix",
			content: "IMPLEMENTOR=\"Oracle Corporation\"\nJAVA_VERSION=\"17.0.13-ea\"\nJAVA_RUNTIME_VERSION=\"17.0.13-ea+8-LTS\"\n",
			wantVer: "17.0.13-ea+8",
			wantImp: "Oracle Corporation",
		},
		{
			name:    "unrelated file named release",
			content: "RELEASE=2026.11\nCHANNEL=stable\n",
		},
		{
			name:    "java_version without jdk markers ignored",
			content: "JAVA_VERSION=\"17.0.13\"\n",
		},
		{
			name:    "invalid java version",
			content: "IMPLEMENTOR=\"Custom\"\nJAVA_VERSION=\"not-a-version\"\n",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseJDKRelease(strings.NewReader(tt.content))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantVer == "" {
				if got != nil {
					t.Fatalf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil || got.Version != tt.wantVer {
				t.Fatalf("got %+v, want version=%q", got, tt.wantVer)
			}
			if tt.wantImp != "" && got.Implementor != tt.wantImp {
				t.Errorf("implementor = %q, want %q", got.Implementor, tt.wantImp)
			}
			if tt.wantImpVer != "" && got.ImplementorVersion != tt.wantImpVer {
				t.Errorf("implementor_version = %q, want %q", got.ImplementorVersion, tt.wantImpVer)
			}
			if tt.wantModules != nil && !slices.Equal(got.Modules, tt.wantModules) {
				t.Errorf("modules = %v, want %v", got.Modules, tt.wantModules)
			}
		})
	}
}
