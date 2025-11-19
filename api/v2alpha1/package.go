/*
Copyright 2022.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v2alpha1

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/blang/semver/v4"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var PackageKind = "Package"

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster

// Package is the Schema for the packages API
//
// +kubebuilder:validation:XValidation:rule="self.metadata.name == self.name",message="metadata.name must equal spec.name"
type Package struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +kubebuilder:validation:Required
	Spec PackageSpec `json:"spec"`
}

type PackageSpec struct {
	// name is the identifier of the package, which must be unique within a catalog.
	//
	// name is required, immutable, and follows the DNS subdomain standard
	// as defined in [RFC 1123]. It must contain only lowercase alphanumeric characters,
	// hyphens (-) or periods (.), start and end with an alphanumeric character,
	// and be no longer than 253 characters.
	//
	// Some examples of valid values are:
	//   - some-package
	//   - 123-package
	//   - 1-package-2
	//   - somepackage
	//
	// Some examples of invalid values are:
	//   - -some-package
	//   - some-package-
	//   - thisisareallylongpackagenamethatisgreaterthanthemaximumlength
	//   - some.package
	//
	// [RFC 1123]: https://tools.ietf.org/html/rfc1123
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MaxLength:=253
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="name is immutable"
	// +kubebuilder:validation:XValidation:rule="self.matches(\"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$\")",message="name must be a valid DNS1123 subdomain. It must contain only lowercase alphanumeric characters, hyphens (-) or periods (.), start and end with an alphanumeric character, and be no longer than 253 characters"
	Name string `json:"name"`

	// displayName is the user-friendly name of the package, often used in presentation layers.
	//
	// displayName must consist of alphanumeric sequences (containing uppercase or lowercase letters,
	// digits, and hyphens) separated by single spaces. It must start and end with an alphanumeric character,
	// and be no longer than 253 characters.
	//
	// Some examples of valid values are:
	//   - Some Package
	//   - 123 Package
	//   - 1 Package 2
	//   - Some-Package
	//   - SomePackage
	//   - some package
	//
	// Some examples of invalid values are:
	//   - Some  Package (double space)
	//   -  Some Package (leading space)
	//   - Some Package  (trailing space)
	//   - Some.Package (period not allowed)
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MaxLength:=253
	// +kubebuilder:validation:XValidation:rule="self.matches(\"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?( [A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$\")",message="displayName must consist of alphanumeric sequences (containing uppercase or lowercase letters, digits, and hyphens) separated by single spaces, start and end with an alphanumeric character, and be no longer than 253 characters"
	DisplayName string `json:"displayName"`

	// contactInfo is a required field that provides contact information
	// for the maintainers of this package.
	//
	// +kubebuilder:validation:Required
	ContactInfo PackageContactInfo `json:"contactInfo,omitempty"`

	// minorVersions is an optional field that provides support lifecycle and/or platform compatibility information
	// for each minor version of the package. The structure of the minor versions implicitly define the release tier
	// of the package.
	//
	// If minorVersions are not specified, the assumption is that the package's support is best-effort and
	// community-driven only, and that all versions in the catalog are compatible with all versions of all platforms.
	//
	// Package authors typically use one of three standard release tier strategies:
	//
	// Platform-aligned: There is generally a 1-to-1 mapping between package minor version and platform version.
	// Each package minor version lists exactly one platform version in its compatibility list. Each package minor
	// version also lists the possible platform update versions in its requiresUpdate list. This enables platforms
	// updates be able to run without having to perform operator updates on intermediate platform versions.
	//
	// Example progression assuming 4.16 is the latest platform release:
	//   - package v1.0: compatibility: [4.12], requiresUpdate: [4.13, 4.14]
	//   - package v1.1: compatibility: [4.13], requiresUpdate: [4.14]
	//   - package v1.2: compatibility: [4.14], requiresUpdate: [4.15, 4.16]
	//   - package v1.3: compatibility: [4.15], requiresUpdate: [4.16]
	//   - package v1.4: compatibility: [4.16], requiresUpdate: []
	//
	// In this example, the following progression is possible:
	//   1. Install platform 4.12
	//   2. Install package 1.0
	//   3. Update platform from 4.12 to 4.14 (via 4.13), then update package from 1.0 to 1.2
	//	 4. Update platform from 4.14 to 4.16 (via 4.15), then update package from 1.2 to 1.4
	//
	// Platform-agnostic: Each package minor version lists multiple platform versions in its compatibility
	// list with a sliding window as platform versions increase. Each package minor version is compatible
	// with at least 2 platform versions, and each platform version is compatible with at least 2
	// package minor versions. In order to support platform updates beyond the next minor version,
	// platform-agnostic packages must ensure that there is a common package minor version that is compatible with
	// the source platform version, the destination platform version, and all intermediate platform versions.
	//
	// Example progression assuming 4.16 is the latest platform release:
	//   - package v1.0: compatibility: [4.12, 4.13, 4.14]
	//   - package v1.1: compatibility: [4.13, 4.14, 4.15]
	//   - package v1.2: compatibility: [4.14, 4.15, 4.16]
	//   - package v1.3: compatibility: [4.15, 4.16]
	//   - package v1.4: compatibility: [4.16]
	//
	// In this example, the following progression is possible:
	//   1. Install platform 4.12
	//   2. Install package 1.0
	//   3. Update platform from 4.12 to 4.14 (via 4.13)
	//   4. Update package from 1.0 to 1.2, then update platform from 4.14 to 4.16 (via 4.15)
	//   5. Update package from 1.2 to 1.4
	//
	// Rolling: The latest package minor version is compatible with all currently supported platform
	// versions. Package authors maintain backward compatibility across a wide range of platform versions.
	// Users are expected to accept updates to the latest package minor version at all times.
	//
	// Example for package v1.5:
	//   - compatibility: [4.12, 4.13, 4.14, 4.15, 4.16]
	//
	// +optional
	MinorVersions []MinorVersion `json:"minorVersions,omitempty"`
}

// PackageContactInfo provides contact information for package maintainers.
type PackageContactInfo struct {
	// email is the contact email address for the package maintainers.
	//
	// It is strongly recommended to use a distribution list or group email
	// address that represents multiple maintainers rather than a single
	// person's email address. This ensures continuity of support and
	// avoids single points of contact failure.
	//
	// email must be a valid email address with a maximum length of 254 characters.
	//
	// Examples of recommended values:
	//   - package-maintainers@example.com
	//   - support@mypackage.io
	//   - dev-team@company.com
	//
	// Examples of discouraged values (individual addresses):
	//   - john.doe@example.com
	//   - jane@personal.com
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength:=1
	// +kubebuilder:validation:MaxLength:=254
	Email string `json:"email"`

	// securityEmail is the contact email address for reporting security vulnerabilities.
	//
	// It is strongly recommended to use a dedicated security team email address
	// or distribution list rather than a general support email or individual address.
	// This ensures security issues are handled by appropriate personnel with proper
	// confidentiality and urgency.
	//
	// securityEmail must be a valid email address with a maximum length of 254 characters.
	//
	// Examples of recommended values:
	//   - security@example.com
	//   - vuln-reports@mypackage.io
	//   - security-team@company.com
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength:=1
	// +kubebuilder:validation:MaxLength:=254
	SecurityEmail string `json:"securityEmail"`

	// featureIssueTracker is an optional field that specifies where users
	// can submit feature requests for this package.
	//
	// +optional
	FeatureIssueTracker *IssueTracker `json:"featureIssueTracker,omitempty"`

	// bugIssueTracker is an optional field that specifies where users
	// can report bugs for this package.
	//
	// +optional
	BugIssueTracker *IssueTracker `json:"bugIssueTracker,omitempty"`
}

// IssueTracker represents an issue tracking system where users can submit
// issues, feature requests, or bug reports.
type IssueTracker struct {
	// url is the web address of the issue tracker.
	//
	// url must be a valid URL with either http or https scheme, consisting of
	// a scheme, domain, optional port, and path.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength:=1
	// +kubebuilder:validation:MaxLength:=512
	URL string `json:"url"`

	// projectID is the identifier of the project within the issue tracker.
	//
	// projectID is required and must be a non-empty string.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength:=1
	// +kubebuilder:validation:MaxLength:=256
	ProjectID string `json:"projectID"`

	// componentID is an optional identifier for a specific component within
	// the project in the issue tracker.
	//
	// +optional
	// +kubebuilder:validation:MaxLength:=256
	ComponentID string `json:"componentID,omitempty"`
}

// MinorVersion represents a minor version of the package along with its compatibility information.
type MinorVersion struct {
	// version is the minor version of the package in the format "<major>.<minor>".
	//
	// version must follow semantic versioning rules for major and minor version numbers.
	// Both major and minor must be non-negative integers with no leading zeros (except "0" itself),
	// and must be no larger than 19 digits to fit within uint64.
	//
	// Some examples of valid values are:
	//   - 1.0
	//   - 2.15
	//   - 10.3
	//   - 0.1
	//
	// Some examples of invalid values are:
	//   - 01.0 (leading zero)
	//   - 1.05 (leading zero)
	//   - 1 (missing minor version)
	//   - 1.0.0 (patch version not allowed)
	//
	// +kubebuilder:validation:Required
	Version MajorMinor `json:"version"`

	// minimumUpdateVersion is an optional field that specifies the minimum package version
	// required to update into this minor version.
	//
	// This field allows package authors to enforce upgrade paths and prevent unsupported
	// version jumps. If not set, the minimum version is assumed to be <major>.0.0, which
	// aligns with semantic versioning expectations that major versions never introduce
	// breaking changes within the same major version line.
	//
	// The version must be a valid semantic version in the format <major>.<minor>.<patch>
	// with an optional pre-release (e.g., "1.2.3", "1.2.3-alpha.1").
	//
	// +optional
	MinimumUpdateVersion SemverVersion `json:"minimumUpdateVersion,omitempty"`

	// lifecycle is an optional field that defines the support milestones and their dates for this minor version.
	//
	// If lifecycle is not specified, the assumption is that there is no official support for this minor version.
	//
	// +optional
	Lifecycle *PackageLifecycleDates `json:"lifecycle,omitempty"`

	// compatibility is an optional list of platforms and their versions that this
	// package minor version is fully compatible with.
	//
	// Each entry specifies a platform name and the list of platform versions that
	// are fully compatible with this package version.
	//
	// The most common update methodology is for package authors to list multiple platform
	// versions in this field, where each package minor version is compatible with at least
	// 2 platform versions, and each platform version is compatible with at least 2 package
	// minor versions. This creates an overlap that allows users to update the package before
	// updating their platform, ensuring continuous compatibility during platform migrations.
	//
	// +optional
	Compatibility []PlatformVersionList `json:"compatibility,omitempty"`

	// requiresUpdate is an optional list of platforms and their versions for which
	// an update of this package is required.
	//
	// If running on any platform version listed here, users must update to a newer
	// minor version of the package. This field indicates that while this package
	// version may still work on these platform versions, it is not fully supported
	// and users should migrate to a newer package minor version that lists those
	// platform versions in its compatibility field instead.
	//
	// This field is used when package authors list only one platform version in their
	// compatibility field for each package minor version. In this methodology, older
	// package versions list newer platform versions in requiresUpdate, which allows
	// users to update their platform first while running the older package version,
	// then update to a newer package version where that platform version appears in
	// the compatibility field.
	//
	// +optional
	RequiresUpdate []PlatformVersionList `json:"requiresUpdate,omitempty"`
}

// MajorMinor represents a major.minor version pair that serializes as a string in the format "<major>.<minor>".
//
// +kubebuilder:validation:Type=string
// +kubebuilder:validation:XValidation:rule="self.matches(\"^(0|[1-9][0-9]{0,18})\\\\.(0|[1-9][0-9]{0,18})$\")",message="version must be in the format <major>.<minor> with no leading zeros and each component no larger than 19 digits"
type MajorMinor struct {
	Major uint64
	Minor uint64
}

// majorMinorRegex validates major.minor version format with no leading zeros.
// Limits to 19 digits to fit within uint64 (max uint64 is 18446744073709551615).
var majorMinorRegex = regexp.MustCompile(`^(0|[1-9][0-9]{0,18})\.(0|[1-9][0-9]{0,18})$`)

// MarshalJSON implements json.Marshaler interface for MajorMinor.
// It marshals the MajorMinor struct into a string in the format "<major>.<minor>".
func (m MajorMinor) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("\"%d.%d\"", m.Major, m.Minor)), nil
}

// UnmarshalJSON implements json.Unmarshaler interface for MajorMinor.
// It unmarshals a string in the format "<major>.<minor>" into a MajorMinor struct.
func (m *MajorMinor) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}

	// Validate format matches semver major.minor (no leading zeros except "0")
	matches := majorMinorRegex.FindStringSubmatch(s)
	if matches == nil {
		return fmt.Errorf("invalid MajorMinor format: expected <major>.<minor> with no leading zeros, got %q", s)
	}

	// Ensure regex has the expected number of capture groups
	if len(matches) != 3 {
		panic(fmt.Sprintf("majorMinorRegex returned unexpected number of matches: expected 3, got %d", len(matches)))
	}

	// Parse major and minor from submatches (no error check needed since regex guarantees valid format)
	major, _ := strconv.ParseUint(matches[1], 10, 64)
	minor, _ := strconv.ParseUint(matches[2], 10, 64)

	m.Major = major
	m.Minor = minor
	return nil
}

// PlatformVersionList represents a list of versions for a specific platform.
type PlatformVersionList struct {
	// name is the name of the platform.
	//
	// This can be any arbitrary platform identifier such as a Kubernetes distribution,
	// cloud provider, operating system, or other runtime environment.
	//
	// Examples of platform names:
	//   - kubernetes
	//   - openshift
	//   - rancher
	//   - eks
	//   - gke
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength:=1
	Name string `json:"name"`

	// versions is a list of platform versions in the format "<major>.<minor>".
	//
	// Each version must follow semantic versioning rules for major and minor version numbers.
	// Both major and minor must be non-negative integers with no leading zeros (except "0" itself),
	// and must be no larger than 19 digits to fit within uint64.
	//
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems:=1
	Versions []MajorMinor `json:"versions"`
}

// PackageLifecycleDates defines the support lifecycle milestones and their dates for a package minor version.
type PackageLifecycleDates struct {
	// fullSupport is the date when full support begins for this package minor version.
	//
	// During full support, the package receives bug fixes and security updates.
	//
	// +kubebuilder:validation:Required
	FullSupport Date `json:"fullSupport"`

	// maintenance is the date when maintenance mode begins (and full support ends).
	//
	// During maintenance mode, the package receives only major bug fixes and security updates.
	//
	// +kubebuilder:validation:Required
	Maintenance Date `json:"maintenance"`

	// extensions is an optional list of dates when extended support periods begin.
	//
	// Each date represents the start of an extended support period (and the end of the previous period).
	// Extended support provides only critical bug fixes and security updates.
	//
	// +optional
	Extensions []Date `json:"extensions,omitempty"`

	// endOfLife is the date when end of life begins (and all support ends).
	//
	// After this date, no updates of any kind will be provided.
	//
	// +kubebuilder:validation:Required
	EndOfLife Date `json:"endOfLife"`
}

// Date represents a date in YYYY-MM-DD format.
//
// +kubebuilder:validation:Type=string
// +kubebuilder:validation:Format=date
// +kubebuilder:validation:XValidation:rule="self.matches(\"^[0-9]{4}-[0-9]{2}-[0-9]{2}$\")",message="date must be in YYYY-MM-DD format"
type Date struct {
	t time.Time
}

func (d *Date) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return err
	}
	d.t = t
	return nil
}

func (d Date) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.t.Format("2006-01-02"))
}

// SemverVersion is a wrapper for a semver version struct that makes it possible
// to use semver versions in API definitions for CRDs.
//
// +kubebuilder:validation:Type=string
// +kubebuilder:validation:MaxLength:=64
// +kubebuilder:validation:XValidation:rule="!self.contains('+')",message="build metadata is not permitted"
// +kubebuilder:validation:XValidation:rule="self.matches(\"^(0|[1-9][0-9]*)\\\\.(0|[1-9][0-9]*)\\\\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\\\\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*)?$\")",message="minimumUpdateVersion must be a valid semantic version"
type SemverVersion struct {
	semver.Version
}
