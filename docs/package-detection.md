# Package detection

How `collect` finds packages in each ecosystem, and how it tags packages that are installed but are not part of what an image runs.

## Supported ecosystems

| Ecosystem | Scan Target | Platform |
|---|---|---|
| RHEL / AlmaLinux / Rocky Linux / Oracle Linux / CentOS (RPM) | Parses `var/lib/rpm` / `usr/lib/sysimage/rpm` directly (BDB, NDB, or SQLite) | Linux only (any OS for `--image` scans) |
| Debian / Ubuntu-based (DPKG) | Parses `var/lib/dpkg/status` directly | Linux only (any OS for `--image` scans) |
| Alpine (APK) | Parses `/lib/apk/db/installed` directly | Linux only (any OS for `--image` scans) |
| PyPI | `site-packages`/`dist-packages` (`*.dist-info/METADATA`) as the primary source, plus `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock` / fallback: `pip list`* | Linux / Windows |
| npm / yarn / pnpm | `package-lock.json`, `npm-shrinkwrap.json` (used instead of a `package-lock.json` next to it, as npm does), `yarn.lock` (Yarn 1 and Yarn 2 or later), `pnpm-lock.yaml`, and the packages installed in a `node_modules` that has none of them next to it — see [npm without a lock file](#npm-without-a-lock-file) / fallback: `npm list -g`, `pnpm list -g`* | Linux / Windows |
| Go (go modules) | `go.mod`; with `--build-tools`, resolved with `go list -m all` and `go mod graph`‡ | Linux / Windows |
| Go (binaries) | Modules statically linked into a compiled binary (e.g. a base image's bundled tools), read from the binary's embedded build info — same data as `go version -m`† | Image scans only |
| Composer (PHP) | `composer.lock` | Linux / Windows |
| Cargo (Rust) | `Cargo.lock`, registry crates only | Linux / Windows |
| Bundler (Ruby) | `Gemfile.lock`, gems from rubygems.org only‡ | Linux / Windows |
| NuGet (.NET) | `*.deps.json` of every built or published application and of the shared frameworks (the .NET runtime itself, as `Microsoft.NETCore.App.Runtime.<rid>`), and `packages.lock.json` — see [NuGet](#nuget-net) | Linux / Windows |
| WordPress | Core, plugins and themes of every site under the scan path: `wp-includes/version.php` and the headers of `wp-content/plugins` and `wp-content/themes` — see [WordPress](#wordpress) | Linux / Windows |
| Runtimes outside a package manager | Node.js, Python and Java unpacked or built from source (the official `node`, `python` and `eclipse-temurin` images, nvm, pyenv), read from files the install writes — see [Runtimes](#runtimes-outside-a-package-manager) | Linux / Windows (Java) |
| Maven (Java) | `pom.xml`; with `--build-tools`, resolved with `mvn dependency:tree`‡ | Linux / Windows |
| Gradle (Java/Kotlin) | `gradle.lockfile` / `build.gradle` / `build.gradle.kts` | Linux / Windows |
| Java artifacts | `*.jar`, `*.war`, `*.ear` — reads `META-INF/maven/*/pom.properties`, recurses into `WEB-INF/lib` and `BOOT-INF/lib`; for a library without it, see [Java libraries without coordinates](#java-libraries-without-coordinates) | Linux / Windows |
| Windows Server | The registry: release, installation type and OS build including the UBR, the .NET Framework releases installed with the highest file version of each runtime, Exchange Server with its build, and SQL Server instances with their builds — see [Windows Server](#windows-server)* | Windows only |

\* Only runs for a whole-system scan (`--scan-path` at the filesystem root, the default with no `--image`): skipped for `--image`/`--dockerfile` scans and for any `--scan-path` narrower than the root, since `pip`/`npm`/`pnpm` here always query this process's own host environment regardless of `--scan-path` — never the extracted image or the scanned subdirectory.

† Only runs for `--image`/`--dockerfile` scans, walking every regular file under the extracted rootfs and attempting to parse it as a Go binary. Skipped for host scans, where opening every executable on the live filesystem would be far noisier and slower than auditing one image layer.

‡ Some of what a project depends on is only known to its own build tool, and running that tool can run code from the scanned directory: a `Gemfile` is a Ruby program, and a Maven project can load extensions. So `collect` and `scan` only read files, unless `--build-tools` is given. Use it only on code you trust. It is not available for images. Without it, `collect` warns when it matters:

- **Go**: you get the modules `go.mod` declares and whether each is direct, but no dependency relationships, so a dependency graph built from the SBOM comes out empty. A `go.mod` written for Go 1.16 or older also lacks its indirect modules.
- **Maven**: you get the dependencies written in `pom.xml` with a version. Those they bring in, and those whose version comes from a parent or a BOM, are missing.
- **Bundler**: gems of groups left out at install time (`BUNDLE_WITHOUT`) are reported like any other gem.

Every collector skips directories named `testdata` below the scan path: they hold test fixtures (the Go toolchain never builds them, and the local security checks skip them too), so a manifest there is not a real dependency. The `--scan-path` itself is always scanned, whatever it is called: `testdata`, or a name one collector leaves out below it, such as `node_modules`, `target`, `build` or `vendor`.

On a Windows host scanning a whole drive (the default `--scan-path`, `C:\`), the file-based collectors also skip the drive's `Windows`, `$Recycle.Bin` and `System Volume Information` directories. They hold the OS and its bookkeeping, not installed applications, and walking them made a default scan take far longer; the OS itself comes from the `windows` collector, which reads the registry. A `--scan-path` below the drive root is walked in full.

While collecting, each source prints a line to stderr when it starts and when it finishes, with the packages it found and the time it took, so a long filesystem walk is not mistaken for a hang.

## Windows Server

On a Windows Server host, the OS itself is reported as one package, read from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`:

| Field | Value |
|---|---|
| Name | The product as Microsoft's Security Update Guide names it, from `CurrentBuild`: `Windows Server 2016` (14393), `2019` (17763), `2022` (20348) or `2025` (26100). A Server Core installation (`InstallationType` = `Server Core`) is its own product: `Windows Server 2022 (Server Core installation)` |
| Version | The full OS build, including the update build revision (`UBR`) that each monthly cumulative update raises: `10.0.20348.5761` |
| Ecosystem / source | `advisory` / `windows-registry` |
| PURL | `pkg:generic/microsoft/Windows%20Server%202022@10.0.20348.5761` |
| Installed features | The optional features installed, by their language-neutral names (`DNS-Server-Full-Role`, `DHCPServer`, ...), from `Win32_OptionalFeature` (through PowerShell, about a second), as the SBOM property `heretix:windows-features` (comma-separated). Left out when they cannot be read |

heretix-api reports the CVEs whose fixing update has a higher build than this one, so a server one month behind gets that month's CVEs, and a server on the latest update gets none. Installed KBs are not read: cumulative updates replace each other, so the build alone says which fixes are in.

**Installed programs.** The programs Windows lists as installed ("Installed apps", or Programs and Features) are in the SBOM too, read from the `Uninstall` registry keys: name, version and publisher, as Windows has them, and whom each is installed for (all users, or the accounts, as the SBOM property `heretix:installed-for`). **They are listed, not checked for vulnerabilities**: the names are free text ("7-Zip 24.08 (x64)") that vulnerability sources do not use, so a lookup would come back empty and read as "no vulnerabilities". `collect`, `check` and `scan` say how many there are, and they are not counted as packages. Left out: updates of a program, the parts its installer hides (`SystemComponent`), and software copied without an installer, which Windows does not know of. Programs installed for one user only are registered in that user's own registry file. For a signed-in user it is read where Windows has it loaded. For a user who is signed out, `NTUSER.DAT` is copied to a directory under `%WINDIR%\Temp` that only administrators can open, and the copy is loaded under `HKEY_USERS` as `heretix-cli-profile-…`, read, unloaded and deleted before the next one is made: the original is never opened for writing, and only the `Uninstall` key is read. This needs an administrator; a warning says how many profiles could not be read. The SBOM therefore holds account names: keep that in mind before handing it to someone else. The programs are part of the `windows` source, so `--skip windows` leaves them out with the rest of it.

A Windows Server release heretix-api has no data for (an annual channel release such as 23H2, or one newer than 2025) is reported under its own name, or its build when the name is another release's, with a warning: vulnerabilities in the OS and its .NET Framework cannot be reported, and heretix-api says so in its answer. Exchange Server and SQL Server on it are still reported and checked, as they are judged by their own builds. Windows 10 and 11 and Nano Server are not covered: a warning says so, and nothing is reported for them.

Each .NET Framework release installed on the server is a package of its own, named as the Security Update Guide names it per release and OS:

| Field | Value |
|---|---|
| Name | `Microsoft .NET Framework 4.8.1 on Windows Server 2025`. The 4.x release comes from the `Release` value of `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full` (4.6.2 to 4.8.1); 3.5 is reported when `NDP\v3.5` has `Install` = 1. A Server Core installation uses the same name, as Microsoft lists .NET only per release |
| Version | The highest file version among the DLLs in the runtime's directory: `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319` for 4.x (`4.8.9366.0`), `v2.0.50727` for 3.5 (`2.0.50727.9192`). Only versions of the runtime's own numbering count (4.x or 2.0), not other products in the same directory (`Microsoft.JScript.dll` is 14.x) |
| Ecosystem / source | `advisory` / `windows-files` |
| PURL | `pkg:generic/microsoft/Microsoft%20.NET%20Framework%204.8.1%20on%20Windows%20Server%202025@4.8.9366.0` |

Microsoft gives the fix of each .NET CVE as the file version its update brings. An update replaces only some of the runtime's files (on a Windows Server 2025 with the December 2026 update, `clr.dll` was at `4.8.9366.0` and `System.Xml.dll` still at `4.8.9363.0`), so the highest version is the update the server has. The registry's own `Version` value (`4.8.09221`) names the release and does not change with updates. A 4.x release older than 4.6.2, or a release whose directory gives no file version, is left out with a warning.

Exchange Server, when the server has it, is one package named as heretix-api stores MSRC's products:

| Field | Value |
|---|---|
| Name | `Microsoft Exchange Server`. It is present when `HKLM\SOFTWARE\Microsoft\ExchangeServer\v15\Setup` exists |
| Version | The file version of `Bin\ExSetup.exe` under the install directory (`MsiInstallPath`, by default `C:\Program Files\Microsoft\Exchange Server\V15`): `15.2.1544.25`. The third number is the cumulative update and each security update raises the fourth, so heretix-api judges the build against the fix of its own cumulative update. The build Exchange reports about itself (`AdminDisplayVersion`) can lag behind an update, so it is not used |
| Ecosystem / source | `advisory` / `windows-files` |
| PURL | `pkg:generic/microsoft/Microsoft%20Exchange%20Server@15.2.1544.25` |

An Exchange whose `ExSetup.exe` version cannot be read, or that is not a 15.x build, is left out with a warning. A build on a cumulative update heretix-api has no fix for (out of support) is flagged in the response's `coverage.unknownBuild`, since an empty result there says nothing.

Each SQL Server database engine instance on the server is a package, with the build of the instance:

| Field | Value |
|---|---|
| Name | `Microsoft SQL Server`. The instances are the values of `HKLM\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL`, each pointing to its own key (`MSSQL16.MSSQLSERVER`) |
| Version | The `PatchLevel` of the instance's `Setup` key: `16.0.4335.5`. The first number is the release (16 is 2022) and the third tells the security-only track (GDR, builds up to 2999) from the cumulative updates (3000 and up), so heretix-api judges the instance by the fix of its own track |
| Ecosystem / source | `advisory` / `windows-registry` |
| Location | The instance's `SQLPath`. Instances of one server are told apart by it |
| PURL | `pkg:generic/microsoft/Microsoft%20SQL%20Server@16.0.4335.5` |

An instance whose `PatchLevel` cannot be read is left out with a warning naming it. A build of a release that is out of support (2014 and older) is flagged in the response's `coverage.unknownBuild`. Integration Services, Reporting Services, the management tools and the drivers are separate products and are not reported.

What is left out:

- A client Windows (`InstallationType` = `Client`) and Nano Server report nothing, with a warning.
- The OS of a server whose UBR cannot be read is left out with a warning: without it, every CVE since the release would be reported.
- `check` and `scan` report every CVE fixed for the release, including those of server roles the server does not run (DNS Server, DHCP Server, ...): the fix is the same cumulative update, but such a CVE cannot be exploited without the role. heretix-api names the features each such CVE needs, and heretix-management uses the installed features above to set those findings aside as not affected. Only the roles heretix-api can recognise are judged this way: DNS Server, DHCP Server, Routing and Remote Access, AD FS, NPS, Message Queuing, Remote Desktop Gateway, WSUS, IIS, AD CS, Windows Deployment Services, Remote Desktop Licensing, Fax Server, OCSP responder and Network File System. A CVE in Hyper-V, AD DS, Failover Cluster, Print Spooler, SMB, Remote Desktop, WebDAV, iSCSI or the operating system itself always applies (see heretix-api's [data-sources.md](https://github.com/TITeee/heretix-api/blob/main/docs/data-sources.md#microsoft-windows-server) for the full table and the reasons).
- The limits of the matching itself (CVEs fixed before March 2021, hotpatch-track servers, other Microsoft products) are listed in heretix-api's known issues.

A server many months behind can match thousands of CVEs, more than heretix-api returns for one package. heretix-api then returns the most severe ones, and `check` and `scan` print a warning naming the package and how many it matched.

## WordPress

A site is a directory with `wp-includes/version.php`; every site under the scan path is read (a host with several sites, or an image that keeps WordPress in `/usr/src/wordpress` as the official one does). Its packages:

| Package | Name | Version from | PURL |
|---|---|---|---|
| WordPress itself | `core:wordpress` | `$wp_version` in `wp-includes/version.php` | `pkg:wordpress/core/wordpress@6.8.3` |
| A plugin | `plugin:<slug>` | The `Version:` header of its main PHP file | `pkg:wordpress/plugin/akismet@5.3.1` |
| A theme | `theme:<slug>` | The `Version:` header of its `style.css` | `pkg:wordpress/theme/twentytwentyfive@1.3` |

- The ecosystem is `WordPress`, heretix's own: OSV has no WordPress ecosystem and PURL no registered type. heretix-api matches these packages against the Wordfence feed, which keys them by the same slug.
- The slug is the name of the plugin's or theme's directory, which is what wordpress.org names it. A plugin of a single file directly in `wp-content/plugins` is named after the file (`hello.php` is `plugin:hello`, although wordpress.org calls Hello Dolly `hello-dolly`).
- The headers are read as WordPress reads them (the first 8 KB of the file, `Name: value` after optional comment characters, the name in any case). A plugin's main file is the PHP file directly in its directory whose header has `Plugin Name:`, the one named after the directory first. A plugin or theme with no `Version:` is left out, since nothing could be matched.
- **Every installed plugin and theme is reported, active or not.** Which ones are active is in the site's database, which a file scan does not read, and the files of an inactive plugin can still be requested directly.
- All are `direct`. Dependencies are what the headers record: a plugin's `Requires Plugins:` (WordPress 6.5 and later) and a child theme's `Template:`, each to that plugin or theme on the same site when it is installed. `license` and the supplier come from the `License:` and `Author:` headers.
- Not read: must-use plugins (`wp-content/mu-plugins`), drop-ins, and a `wp-content` moved elsewhere with `WP_CONTENT_DIR` or `WP_PLUGIN_DIR`. A plugin's own bundled libraries (`vendor/`, `node_modules`) are found by the Composer and npm collectors, as packages of their own.


## NuGet (.NET)

The `nuget` collector reads two files, each a list of resolved packages with their dependencies:

| File | Where | What it lists |
|---|---|---|
| `<app>.deps.json` | Next to every built or published application (`dotnet build`, `dotnet publish`), and in each shared framework of a dotnet install (`shared/Microsoft.NETCore.App/<version>/`, `shared/Microsoft.AspNetCore.App/<version>/`) | What the application runs with. A shared framework's file names the runtime itself as a package (`Microsoft.NETCore.App.Runtime.linux-x64`), as GitHub's advisories for .NET name it, so the runtime is checked too. A self-contained application's runtime pack (`runtimepack.Microsoft.NETCore.App.Runtime.linux-x64`) is reported under the same name, without its `runtimepack.` prefix |
| `packages.lock.json` | A project's source directory, when `RestorePackagesWithLockFile` is on | Every package restored, per target framework, including development-only ones |

- Only libraries of type `package` and `runtimepack` are reported: `project` is the application or another project of the solution, and `reference` an assembly that came with no package.
- `direct` is what the application's own project depends on (`.deps.json`) or the lockfile's `Direct` type. A `.deps.json` holds no development-only packages, so its packages are all required.
- A .NET SDK installs tools of its own (MSBuild, NuGet, Roslyn, `dotnet-format`), each with a `.deps.json`, so an SDK image lists a few hundred packages. A dotnet installed from an OS package (`dotnet-runtime-8.0` on Ubuntu, RHEL) has its files owned by that package, and is marked OS-managed.
- Not read: `packages.config` and `project.assets.json`, and .NET Framework applications, which have no `.deps.json`.

## Runtimes outside a package manager

The `runtimes` collector finds language runtimes that no package database lists: Node.js and Python under `/usr/local` in the official `node` and `python` images, Java under `/opt/java/openjdk` in `eclipse-temurin`, and the versions nvm and pyenv install in a home directory. Without it the runtime itself is never checked, only the packages around it. Nothing is run; each is read from a file its install writes, and the executable has to be beside it, so headers alone (node-gyp's cache of them) are not a runtime:

| Runtime | Read from | Requires | Name, ecosystem | PURL |
|---|---|---|---|---|
| Node.js | `<root>/include/node/node_version.h` | `<root>/bin/node` | `Node.js`, `product` | `pkg:generic/nodejs/node@22.23.5` |
| Python | `<root>/include/python3.X/patchlevel.h` (`PY_VERSION`) | `<root>/bin/python3.X` | `Python`, `product` | `pkg:generic/python/cpython@3.13.18` |
| Java | `<root>/release` (`JAVA_VERSION`, supplier from `IMPLEMENTOR`) | `<root>/bin/java` | `Java`, none | `pkg:generic/java/java@21.0.13.1` |

- Node.js and Python are named as their heretix-api product catalog entries, with the ecosystem `product`, which heretix-api searches in NVD and the CVE records. heretix-api 0.11.0 and heretix-management 0.13.0 or later are needed; an older heretix-api finds nothing for them, and an older heretix-management imports them as not scanned.
- **Java is listed but not checked**, and `collect` and `scan` warn about each one. NVD names only the exact Oracle releases a Java CVE affects (`21.0.12.1`), which an OpenJDK build such as Temurin `21.0.13.1` never matches, so a check would come back empty and read as "no vulnerabilities".
- A runtime an OS package installed (the distro's `nodejs-devel` owns `/usr/include/node/node_version.h`) is marked OS-managed, like a language package whose file an OS package owns, and is checked through the OS package instead.
- Not read: Node.js on Windows (its installer ships no headers), Python on Windows (`include/patchlevel.h` without a version directory), and runtimes inside `node_modules`.

## Non-runtime packages

A container image usually carries packages that are installed but never run: **kernel headers** (the host kernel is what executes, not `linux-libc-dev`) and **build toolchain** left behind by a build stage (compilers, linkers, `-dev`/`-devel` header packages). On `wordpress:php8.5-fpm` these account for 454 of 721 findings, `linux-libc-dev` alone contributing 388.

`collect` classifies them from the **source package** each binary package was built from — `Source:` in the dpkg status file, `SourceRpm` in the RPM database, `o:` in the APK database. The source package is used rather than the package name because one upstream project is split into many binary packages whose names give nothing away: `libbinutils`, `libctf0`, `libsframe1` and `libgprofng0` are all `Section: libs`, and only their shared `binutils` source identifies them as build tooling.

Two things follow from that same source-package information:

- **Findings are counted per source package, not per binary package.** One `binutils` CVE affects all eight of its binary packages; it is now one row naming the source package, `binutils(8 pkgs)`, rather than eight rows. The source package is shown rather than picking one binary package's name, because most multi-binary sources have no binary package sharing the source's own name at all (`glibc` produces `libc6`/`libc6-dev`/..., never a package literally named `glibc`). If the group's binary packages do not all share one version, the VERSION column shows `multiple` rather than picking one of them.
- **Non-runtime findings are tagged, not hidden.** They are marked `K` (kernel) or `B` (build) in the report and summarised under `Non-runtime:`, so nothing silently disappears. Pass `--runtime-only` to leave them out. A source package can produce both runtime and non-runtime binary packages (`glibc` ships both `libc6` and `libc6-dev`); when the same CVE affects both, the row is never tagged non-runtime, so `--runtime-only` cannot silently drop a finding that does affect something that runs.

Measured on `wordpress:php8.5-fpm`: 1485 findings before, **721** after collapsing per source package, **267** with `--runtime-only`.

The SBOM is unaffected by all of this: every package stays a component (CycloneDX `scope: excluded` plus a `heretix:category` property), because dropping components would break the coverage a complete SBOM is supposed to provide.

`--runtime-only` also changes `check`/`scan`'s CI/CD exit code (1 when findings remain), not just the table -- a build does not fail over a kernel-header or build-toolchain CVE that `--runtime-only` was asked to ignore.

### On a host, only kernel headers count as non-runtime

The classification above is for container images, where the host's kernel is what runs and a compiler is a leftover. On a host the reverse holds: the installed kernel image and modules (`linux-image-*`, `kernel`, `kernel-core`, ...) are what runs, and a toolchain is there because someone installed it, on a build server, CI runner or developer machine, where its vulnerabilities matter. So for a scan that is not of an image (`collect`, `scan` and `check` without `--image`), only kernel **header** packages (`linux-libc-dev`, `linux-headers-*`, `kernel-headers`, `kernel-devel*`) are tagged non-runtime; the kernel itself, compilers and `-dev`/`-devel` packages are reported like any other package.

The two mistakes cost different amounts: a package wrongly tagged non-runtime gets `scope: excluded`, which heretix-management never scans, so its findings disappear without a trace, whereas one wrongly kept as runtime only adds findings that can be seen and ignored.

> Versions up to 0.3.1 applied the image rules to hosts too, so a host's kernel and build packages came out as `scope: excluded` and heretix-management never scanned them. Upload a new SBOM from 0.3.2 or later to bring them back; the next scan then reports their findings.

## npm without a lock file

Packages installed with `npm install -g`, npm's own dependencies (every image built on the official `node` image has them), and applications copied into an image without their lock file are read from the `package.json` of each package in `node_modules`.

- **A lock file wins.** A `node_modules` next to a `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` or `pnpm-lock.yaml` is not read, since the lock file also says which packages are for development only. A lock file that nothing can be read from does not count.
- **A lock file higher up** (an npm workspace) takes away only the packages it lists.
- **pnpm's store.** The packages in `node_modules/.pnpm` are read whether or not there is a `pnpm-lock.yaml`. pnpm leaves the old version of an updated package there for a while; versions missing from pnpm's own record of what is installed (`node_modules/.pnpm/lock.yaml`) are not reported. Without a readable record, all of them are.
- **Bun.** `bun.lock` and `bun.lockb` are not read. The packages `bun install` puts in `node_modules` are; a project with neither those nor another lock file is named in a warning.
- **Not read:** links, and libraries a package carries inside itself outside `node_modules`. The application's own `package.json` is not reported as a package either: a private application's name can be the same as a public package's.
- **npm in an image.** Its dependencies are reported although an application rarely runs npm. Removing npm from the final image (`rm -rf /usr/local/lib/node_modules/npm`) removes the findings with it.

## Java libraries without coordinates

Maven writes a library's groupId, artifactId and version into its JAR. Gradle and Ant do not, so the JARs of Spring, Tomcat, Hibernate and others do not say what they are. `collect` identifies them from a list of the Maven packages that security advisories name, built into heretix-cli:

- **The file name gives the artifact and the version** (`spring-core-6.1.0.jar`), or the manifest the version when the name has none. The list gives the groupId, and the JAR's classes must be where that groupId says (`org/springframework`). When more than one groupId is possible, nothing is reported.
- **Tomcat** is read from its manifests. `catalina.jar` also gives `org.apache.tomcat:tomcat`, the name many advisories use for Tomcat itself.
- These components carry `heretix:identified-by: file-name` in the SBOM.
- **Not found:** a renamed JAR, a library without an advisory when this version of heretix-cli was released, and a library whose classes were merged into another JAR without its `pom.properties`.

## OS-managed language packages

A distro ships many language libraries as its own packages: `python3-urllib3` installs urllib3's `site-packages` directory, the `nodejs` rpm bundles npm and its dependencies under `/usr/lib/node_modules`, `maven` rpms put jars in `/usr/share/java`, and `delve` installs a Go binary at `/usr/bin/dlv`. The PyPI, npm, Maven and Go-binary collectors find these files as well, and would report the library a second time at its upstream version (`urllib3 1.26.5` next to `python3-urllib3 1.26.5-8.el9_8`). That upstream version does not reflect the fixes the distro backports into its own release, so matching it returns findings the distro has already fixed or rates as not affected, or duplicates of what the OS package's own advisory reports.

`collect` reads the file lists the package databases keep (the RPM database, `/var/lib/dpkg/info/*.list`, the APK database). A language package whose evidence file (`dist-info/METADATA`, the `.jar`, the Go binary) one of the distributor's packages owns is tagged `os-managed` and set to `scope: excluded`. Ownership is recorded fact, not a guess from the path: a package that pip, npm or an image's own build put next to the distro's copy is owned by no package and is left alone.

- **Not checked, not tagged.** Unlike non-runtime packages, OS-managed packages are never sent to the vulnerability API: their findings belong to the OS package, which is checked as usual. They stay in the SBOM as components with `heretix:category: os-managed`.
- **Another copy wins.** If the same name and version is also found somewhere nothing owns it (a `requirements.txt` pin, a venv, a binary the image's build copied in), the merged package is not OS-managed and is checked. Go's `stdlib` is recorded per binary for this reason: a stdlib version stays OS-managed only if every binary built with it is.
- **Only for the distributor's own packages.** A package from another publisher (`docker-ce` from Docker's repository, `jenkins`, NodeSource's `nodejs`) is in none of the distributor's advisories, so the language packages inside it are checked like any others. The publisher is what the package database records:
  - **RPM:** the package's `Vendor`, on AlmaLinux, Rocky Linux, RHEL, CentOS and Oracle Linux. EPEL packages (`Fedora Project`) count as another publisher's, since heretix-api has no Fedora advisories.
  - **Debian, Ubuntu:** the mail domain of the package's `Maintainer`; `debian.org`, `debian.net`, `ubuntu.com` and `canonical.com` are the distributor's. A Debian maintainer with a personal address is taken for another publisher, so Python packages in the shared `/usr/lib/python3/dist-packages` always stay OS-managed. PostgreSQL's own repository (PGDG) is maintained by Debian developers and mostly counts as Debian's.
  - **Alpine, other distributions, or no publisher recorded:** every package counts as the distributor's.
- **Windows hosts:** an image extracted onto NTFS loses dpkg's architecture-qualified lists (`libc6:amd64.list`, since `:` can't appear in a file name). Language libraries are nearly always `Architecture: all` packages, whose lists are unaffected.
