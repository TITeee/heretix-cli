package collector

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The names end up in SBOMs, and the table is written from downloaded data.
func TestMavenNamesAreCoordinates(t *testing.T) {
	valid := regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`)
	lines := strings.Split(strings.TrimSpace(mavenNames), "\n")
	if len(lines) < 3000 || !slices.IsSorted(lines) {
		t.Errorf("%d names, sorted: %v", len(lines), slices.IsSorted(lines))
	}
	for _, l := range lines {
		if !valid.MatchString(l) {
			t.Errorf("not a coordinate: %q", l)
		}
	}
}

func TestIdentifyJAR(t *testing.T) {
	const spring, apache = "org/springframework/core/X.class", "org/apache/catalina/X.class"
	version := func(v string) map[string]string { return map[string]string{"Implementation-Version": v} }
	tomcat := func(bundle string) map[string]string {
		return map[string]string{"Implementation-Title": "Apache Tomcat", "Implementation-Version": "10.1.16",
			"Bundle-Name": bundle, "Bundle-SymbolicName": "org.apache." + bundle, "Bundle-Version": "10.1.16"}
	}
	for name, tc := range map[string]struct {
		location string
		manifest map[string]string
		class    string
		want     string
	}{
		"Spring":                        {"/app/spring-core-6.1.0.jar", nil, spring, "org.springframework:spring-core@6.1.0"},
		"inside an application":         {"/app.jar!/BOOT-INF/lib/spring-web-5.3.6.jar", nil, spring, "org.springframework:spring-web@5.3.6"},
		"on Windows":                    {`C:\app\spring-core-6.1.0.jar`, nil, spring, "org.springframework:spring-core@6.1.0"},
		"no version in the name":        {"/app/spring-core.jar", version("6.1.0"), spring, "org.springframework:spring-core@6.1.0"},
		"no version at all":             {"/app/spring-core.jar", nil, spring, ""},
		"a version that is none":        {"/app/spring-core.jar", version("${version}"), spring, ""},
		"Quarkus":                       {"/lib/com.h2database.h2-2.5.252.jar", nil, "org/h2/X.class", "com.h2database:h2@2.5.252"},
		"classes named as the artifact": {"/lib/h2-1.4.200.jar", nil, "org/h2/X.class", "com.h2database:h2@1.4.200"},
		"classes named as the group":    {"/lib/mysql-connector-java-8.0.23.jar", nil, "com/mysql/X.class", "mysql:mysql-connector-java@8.0.23"},
		"a classifier": {"/lib/netty-transport-native-epoll-4.1.100.Final-linux-x86_64.jar", version("4.1.100.Final"), "io/netty/X.class",
			"io.netty:netty-transport-native-epoll@4.1.100.Final"},
		"someone else's classes":     {"/app/spring-core-6.1.0.jar", nil, "com/example/X.class", ""},
		"no classes":                 {"/app/spring-core-6.1.0.jar", nil, "", ""},
		"no advisory names it":       {"/app/my-app-1.0.jar", nil, "com/example/X.class", ""},
		"several groups can have it": {"/lib/hibernate-validator-6.1.7.Final.jar", nil, "org/hibernate/validator/X.class", ""},
		"not a library":              {"/app/spring-core-6.1.0.war", nil, spring, ""},
		"embedded Tomcat":            {"/lib/tomcat-embed-core-10.1.16.jar", tomcat("tomcat-embed-core"), apache, "org.apache.tomcat.embed:tomcat-embed-core@10.1.16"},
		"Tomcat":                     {"/usr/local/tomcat/lib/catalina.jar", tomcat("tomcat-catalina"), apache, "org.apache.tomcat:tomcat-catalina@10.1.16 org.apache.tomcat:tomcat@10.1.16"},
		"Tomcat's servlet API":       {"/lib/servlet-api.jar", map[string]string{"Bundle-Name": "tomcat-servlet-api", "Bundle-SymbolicName": "org.apache.tomcat-servlet-api", "Bundle-Version": "10.1.16"}, "jakarta/servlet/X.class", "org.apache.tomcat:tomcat-servlet-api@10.1.16"},
		"Tomcat 7":                   {"/lib/tomcat-coyote.jar", map[string]string{"Implementation-Title": "Apache Tomcat", "Implementation-Version": "7.0.50"}, apache, "org.apache.tomcat:tomcat-coyote@7.0.50"},
		"Tomcat's translations":      {"/lib/tomcat-i18n-ja.jar", tomcat("tomcat-i18n-ja"), apache, ""},
	} {
		classes := classRoots{}
		classes.add(tc.class)
		var got []string
		for _, c := range identifyJAR(tc.location, tc.manifest, classes) {
			got = append(got, c.groupID+":"+c.artifactID+"@"+c.version)
		}
		if s := strings.Join(got, " "); s != tc.want {
			t.Errorf("%s: got %q, want %q", name, s, tc.want)
		}
	}
}

// What a library says of itself goes before its file name.
func TestJarCoordinatesOfItsOwnGoFirst(t *testing.T) {
	class := entry{"org/springframework/X.class", nil}
	named := func(entries ...entry) []string {
		path := filepath.Join(t.TempDir(), "spring-core-6.1.0.jar")
		if err := os.WriteFile(path, zipOf(t, entries...), 0o644); err != nil {
			t.Fatal(err)
		}
		pkgs, err := parseJavaArchiveFile(path, false)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range pkgs {
			got = append(got, strings.TrimSpace(p.Name+"@"+p.Version+" "+p.IdentifiedBy))
		}
		return got
	}
	manifest := func(text string) entry { return entry{"META-INF/MANIFEST.MF", []byte(text)} }
	const sections = "Manifest-Version: 1.0\r\n\r\nName: org/other/\r\nImplementation-Vendor-Id: other\r\nImplementation-Title: other\r\nImplementation-Version: 3.0\r\n"
	for name, tc := range map[string]struct {
		entries []entry
		want    string
	}{
		"pom.properties":                        {[]entry{class, pomProperties("mine")}, "g:mine@1.0"},
		"the file name":                         {[]entry{class}, "org.springframework:spring-core@6.1.0 file-name"},
		"a manifest about one of its packages":  {[]entry{class, manifest(sections)}, "org.springframework:spring-core@6.1.0 file-name"},
		"a complete manifest, nothing else":     {[]entry{manifest("Implementation-Vendor-Id: v\nImplementation-Title: t\nImplementation-Version: 2\n")}, "v:t@2"},
		"a manifest that advisories know":       {[]entry{class, manifest("Implementation-Vendor-Id: org.springframework\nImplementation-Title: spring-web\nImplementation-Version: 2\n")}, "org.springframework:spring-web@2"},
		"a manifest whose title is no artifact": {[]entry{class, manifest("Implementation-Vendor-Id: org.springframework\nImplementation-Title: Spring Core\nImplementation-Version: 2\n")}, "org.springframework:spring-core@6.1.0 file-name"},
	} {
		if got := named(tc.entries...); !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

// A file name is anyone's to choose: it must not bring a name of its own into the SBOM, nor a
// version that is not one.
func TestHostileJarNamesAddNothing(t *testing.T) {
	classes := classRoots{"org/springframework": true, "org/apache": true}
	for _, name := range []string{
		"evil-1.0.jar", "spring-core-.jar", "spring-core-6.1.0\n- injected.jar", "spring-core-6.1.0 x.jar", "spring-core-6.1.0\x1b[2J.jar",
		"spring-core-6?x=y.jar", "-1.jar", ".jar", "....jar", strings.Repeat("a.", 1<<15) + "1.jar",
	} {
		manifest := map[string]string{"Implementation-Title": "Apache Tomcat", "Implementation-Version": "1\x1b[2J", "Bundle-Name": "tomcat-\n"}
		if got := identifyJAR("/app/"+name, manifest, classes); got != nil {
			t.Errorf("%.60q gave %v", name, got)
		}
	}
}
