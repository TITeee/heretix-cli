package collector

import (
	_ "embed"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:generate go run gen_maven_names.go

// mavenNames are the Maven packages security advisories name, one groupId:artifactId a line.
//
//go:embed maven_names.txt
var mavenNames string

// mavenGroups maps the artifactId of each of them to its groupIds.
var mavenGroups = sync.OnceValue(func() map[string][]string {
	groups := map[string][]string{}
	for line := range strings.Lines(mavenNames) {
		if g, a, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			groups[a] = append(groups[a], g)
		}
	}
	return groups
})

// identifiedByFileName is the Package.IdentifiedBy of a library that carries no coordinates.
const identifiedByFileName = "file-name"

// jarFileName splits "spring-core-6.1.0.jar" into the artifact and its version.
var jarFileName = regexp.MustCompile(`^(.+?)-v?(\d[A-Za-z0-9_.+-]*)$`)

var jarVersion = regexp.MustCompile(`^\d[A-Za-z0-9_.+-]*$`)

// classRoots are the first two directories of each package an archive has classes in
// ("org/springframework"), as many as are worth comparing.
type classRoots map[string]bool

const maxClassRoots = 200

func (r classRoots) add(name string) {
	if !strings.HasSuffix(name, ".class") || strings.HasPrefix(name, "META-INF/") || len(r) >= maxClassRoots {
		return
	}
	first, rest, ok := strings.Cut(name, "/")
	if !ok {
		return
	}
	second, _, ok := strings.Cut(rest, "/")
	if !ok {
		second = ""
	}
	r[first+"/"+second] = true
}

// identifyJAR finds the coordinates of a library that does not carry them: Gradle, which Spring is
// built with, does not write META-INF/maven, nor does Tomcat's build. The file name gives the
// artifact and the version, and the advisories' own names the groupId. So only a library that an
// advisory exists for is found, and the name is always one of theirs.
//
// A file name alone is a weak sign, so the classes must be where the groupId says, and a name with
// more than one candidate left is not guessed at.
func identifyJAR(location string, manifest map[string]string, classes classRoots) []mavenCoord {
	if i := strings.LastIndex(location, "!/"); i >= 0 {
		location = location[i+2:]
	}
	file := path.Base(strings.ReplaceAll(location, `\`, "/"))
	if !strings.EqualFold(path.Ext(file), ".jar") {
		return nil
	}
	stem := file[:len(file)-len(".jar")]
	stated := manifest["Implementation-Version"]
	if !jarVersion.MatchString(stated) {
		stated = ""
	}

	if c := identifyTomcat(stem, stated, manifest, classes); c != nil {
		return c
	}

	artifact, version := stem, stated // "spring-core.jar"
	if m := jarFileName.FindStringSubmatch(stem); m != nil {
		artifact, version = m[1], m[2]
		// "netty-transport-native-epoll-4.1.100.Final-linux-x86_64.jar": a classifier follows.
		if stated != "" && strings.HasPrefix(version, stated+"-") {
			version = stated
		}
	}
	if version == "" {
		return nil
	}
	if g, a := groupOf(artifact, classes); g != "" {
		return []mavenCoord{{g, a, version}}
	}
	return nil
}

// groupOf returns the one groupId an artifact can have, and the artifactId. Quarkus names its files
// "io.netty.netty-codec-http", with the groupId in front.
func groupOf(artifact string, classes classRoots) (groupID, artifactID string) {
	if groups := mavenGroups()[artifact]; len(groups) > 0 {
		var found []string
		for _, g := range groups {
			if classes.agree(g, artifact) {
				found = append(found, g)
			}
		}
		if len(found) == 1 && (len(groups) == 1 || !slices.Contains(groups, artifact)) {
			return found[0], artifact
		}
		return "", ""
	}
	for i, r := range artifact {
		if r != '.' {
			continue
		}
		if g, a := artifact[:i], artifact[i+1:]; slices.Contains(mavenGroups()[a], g) && classes.agree(g, a) {
			return g, a
		}
	}
	return "", ""
}

// agree reports whether the classes are where the groupId has them: under its first two parts, or
// under a directory named like the library ("org/h2" for com.h2database:h2, "com/mysql" for mysql).
func (r classRoots) agree(groupID, artifactID string) bool {
	parts := strings.Split(groupID, ".")
	if len(parts) >= 2 && r[parts[0]+"/"+parts[1]] {
		return true
	}
	for root := range r {
		_, second, _ := strings.Cut(root, "/")
		if second != "" && (second == artifactID || second == parts[len(parts)-1]) {
			return true
		}
	}
	return false
}

// identifyTomcat finds the coordinates of Tomcat's own libraries. Those of an installation have no
// version in their names ("catalina.jar"), and their artifactId only in the manifest.
func identifyTomcat(stem, version string, manifest map[string]string, classes classRoots) []mavenCoord {
	if !classes["org/apache"] && !classes["jakarta/servlet"] && !classes["javax/servlet"] {
		return nil
	}
	artifact := manifest["Bundle-Name"]
	if manifest["Bundle-SymbolicName"] == "org.apache."+artifact && strings.HasPrefix(artifact, "tomcat-") {
		if v := manifest["Bundle-Version"]; version == "" && jarVersion.MatchString(v) {
			version = v
		}
	} else if manifest["Implementation-Title"] == "Apache Tomcat" {
		// Up to Tomcat 8 there is no bundle name.
		artifact = stem
		if m := jarFileName.FindStringSubmatch(stem); m != nil {
			artifact = m[1]
		}
		if !strings.HasPrefix(artifact, "tomcat-") {
			artifact = "tomcat-" + artifact
		}
	} else {
		return nil
	}
	if version == "" {
		return nil
	}
	group := "org.apache.tomcat"
	if strings.HasPrefix(artifact, "tomcat-embed-") {
		group = "org.apache.tomcat.embed"
	}
	if !slices.Contains(mavenGroups()[artifact], group) {
		return nil
	}
	found := []mavenCoord{{group, artifact, version}}
	if artifact == "tomcat-catalina" && !jarFileName.MatchString(stem) {
		// catalina.jar is at the heart of every installation, which advisories name "tomcat".
		found = append(found, mavenCoord{group, "tomcat", version})
	}
	return found
}
