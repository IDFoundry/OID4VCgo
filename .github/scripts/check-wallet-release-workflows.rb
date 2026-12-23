#!/usr/bin/env ruby
# These workflows consume external source and also build binary distributions.
# Validate their effective cache settings and the trust boundary between jobs.
require "yaml"

def validate(condition, location, message)
  abort "#{location}: #{message}" unless condition
end

def workflow(path)
  YAML.safe_load_file(path, aliases: true)
end

def cache_mode(config, job)
  job.fetch("cache-mode") { config["cache-mode"] }
end

Dir.glob(".github/workflows/*-interop.yml").each do |file|
  config = workflow(file)
  config.fetch("jobs").each do |name, job|
    validate(%w[read none].include?(cache_mode(config, job)), "#{file} #{name}", "upstream jobs require read-only or disabled caches")
  end
end

scorecard = workflow(".github/workflows/scorecard.yml")
analysis = scorecard.fetch("jobs").fetch("analysis")
validate(cache_mode(scorecard, analysis) == "none", "scorecard", "disable cache access for the Scorecard action")

%w[swift kotlin].each do |platform|
  file = ".github/workflows/wallet-#{platform}-release.yml"
  config = workflow(file)
  build, publish = config.fetch("jobs").fetch_values("build", "publish")
  [build, publish].each do |job|
    validate(cache_mode(config, job) == "none", file, "release caches must be disabled")
    validate(job.fetch("steps").none? { |s| s["uses"].to_s.match?(%r{\Aactions/cache(?:/|@)}) }, file,
             "remove release cache actions")
  end
  validate(build["environment"].nil? && build.fetch("permissions").values.all? { |p| p == "read" }, file,
           "build job must run without publish or signing permissions")
  validate(!build.to_s.include?("secrets."), file, "build job uses a secret")
  validate(publish["environment"] == "mobile-release" && Array(publish["needs"]).include?("build"), file,
           "protected publication must depend on the build")
  steps = build.fetch("steps")
  actions = steps.select { |s| s.key?("uses") }
  go = actions.select { |s| s["uses"].start_with?("actions/setup-go@") }
  validate(go.one? && go.first.dig("with", "cache") == false, file, "disable setup-go caching")
  if platform == "kotlin"
    gradle = actions.select { |s| s["uses"].start_with?("gradle/actions/setup-gradle@") }
    validate(gradle.one? && gradle.first.dig("with", "cache-disabled") == true, file, "disable Gradle caching")
  end
  gate = steps.index { |s| s["run"].to_s.include?("check-wallet-native-ci.rb") }
  caches = %w[GOCACHE GOMODCACHE]
  caches << "GRADLE_USER_HOME" if platform == "kotlin"
  cold = steps.index do |s|
    script = s["run"].to_s
    caches.all? { |name| script.include?(name + '=$(mktemp -d ') } && script.include?("$GITHUB_ENV")
  end
  verify = steps.index do |s|
    script = s["run"].to_s
    script.include?("go mod verify") && script.include?("git diff --exit-code -- go.mod go.sum mobile/go.mod mobile/go.sum")
  end
  package = steps.index { |s| s["run"].to_s.include?("package-#{platform}-release.sh") }
  validate(gate && cold && verify && package && cold < verify && verify < package && gate < package, file,
           "create fresh caches and check native CI and modules before packaging")
  steps = publish.fetch("steps")
  verify = steps.index { |s| s["run"].to_s.include?("verify-wallet-provenance.sh #{platform}") }
  release = steps.index { |s| s["run"].to_s.include?("gh release create") }
  validate(verify && release && verify < release, file, "verify this platform's provenance before publication")

  # The packages' own documentation names their GitLab releases' check,
  # below; the packaging scripts still write GitHub's for a GitHub release.
  docs = [file, "mobile/#{platform == "swift" ? "ios" : "android"}/package-#{platform}-release.sh"]
  docs.each do |doc|
    commands = File.read(doc).gsub(/\\\s*\n\s*/, " ").scan(/gh attestation verify [^\n`]+/)
    validate(!commands.empty?, doc, "missing consumer verification command")
    commands.each do |cmd|
      signer = "IDFoundry/OID4VCgo/.github/workflows/wallet-#{platform}-release.yml"
      validate(cmd.include?("--signer-workflow #{signer}") && cmd.include?("--source-ref refs/heads/main") &&
               cmd.include?("--deny-self-hosted-runners"), doc, "consumer verification must pin the signer and source")
    end
  end
end
# The GitLab releases: the build job has no token or shared cache, the
# publish job is the protected environment's and requires the build, a
# second build of the Go library that matches it, and the native checks
# from the same pipeline. Each consumer check pins the
# signer the publish job verifies. The Kotlin
# Maven package is the signed files'.
gitlab = YAML.safe_load_file(".gitlab-ci.yml", aliases: true, permitted_classes: [], permitted_symbols: [])
android = %w[mobile-android mobile-android-api26]
peers = %w[protocolsoup-native-ios protocolsoup-native-android]
# The mobile Go job checks this directory list against go list -deps.
# A new linked package must also select the independent peer tests.
mobile_paths = gitlab.fetch(".mobile-rules").fetch("rules").last.fetch("changes").fetch("paths")
go_sources = mobile_paths.grep(%r{\A\w+/\*\*/\*\z}).map { |path| path.delete_suffix("**/*") + "example.go" }
peers.each do |name|
  rules = gitlab.fetch(name).fetch("rules")
  mr = rules.find { |rule| rule.fetch("if").include?('$CI_PIPELINE_SOURCE == "merge_request_event"') }
  paths = mr.fetch("changes")
  flags = File::FNM_PATHNAME | File::FNM_DOTMATCH | File::FNM_EXTGLOB
  selected = ->(file) { paths.any? { |glob| File.fnmatch?(glob, file, flags) } }
  inputs = go_sources + %w[go.mod mobile/go.sum mobile/ios/OID4VCWallet/Package.swift
                           mobile/android/OID4VCWallet/build.gradle.kts interop/protocolsoup/run.sh
                           interop/protocolsoup/native.py interop/protocolsoup/scripts/setup/main.go interop/waltid/scripts/serve/main.go]
  inputs.each { |file| validate(selected.call(file), name, "must run when #{file} changes") }
  %w[wallet/README.md mobile/ABI.md mobile/ios/OID4VCWallet/Guide.docc/Guide.md interop/protocolsoup/README.md].each do |file|
    validate(!selected.call(file), name, "should skip a documentation-only change to #{file}")
  end
end
{
  "swift" => {token: "WALLET_SWIFT_TOKEN", checks: [*peers, *android], signed: "Swift framework",
              docs: ["mobile/ios/package-swift-release.sh", *Dir.glob("mobile/ios/**/*.docc/GoingToProduction.md")]},
  "kotlin" => {token: "WALLET_KOTLIN_TOKEN", checks: [*peers, "mobile-ios", *android],
               signed: "Kotlin library", docs: ["mobile/android/package-kotlin-release.sh", "mobile/android/docs/GettingStarted.md"]},
}.each do |platform, want|
  name = "wallet-#{platform}-release"
  build, publish = gitlab.fetch_values("#{name}-build", "#{name}-publish")
  validate(build["environment"].nil? && !build.to_s.include?(want[:token]) && build["cache"] == [], ".gitlab-ci.yml",
           "#{name}-build must run without the token or a shared cache")
  needs = ["#{name}-build", *["#{name}-rebuild", *want[:checks]].map { |check| {"job" => check, "artifacts" => false} }]
  validate(publish.dig("environment", "name") == "mobile-release" && publish["needs"] == needs,
           ".gitlab-ci.yml", "#{name}-publish must require the build, its second build and all native checks in the same pipeline")
  # The second build compares its own Go library with the listing the
  # release build recorded, from a checkout and caches of its own.
  rebuild = gitlab.fetch("#{name}-rebuild")
  listing = "mobile/build-listing.sh #{platform == "swift" ? "apple" : "android"}"
  recorded = build.fetch("script").join("\n")
  compared = rebuild.fetch("script").join("\n")
  validate(rebuild["needs"] == ["#{name}-build"] && rebuild["cache"] == [] &&
           recorded.match?(/#{Regexp.escape(listing)}.*\| tee "\$RUNNER_TEMP\/wallet-release\/go-library\.txt"/) &&
           compared.include?(listing) && compared.include?('diff "$B/go-library.txt"') &&
           compared.include?('[ "$(cat "$B/source-sha")" = "$(git rev-parse HEAD)" ]'),
           ".gitlab-ci.yml", "#{name}-rebuild must build the release commit again, without a shared cache, and compare it with the release build")
  main_release = %($SCHEDULE == "#{name}" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE != "schedule")
  docs_var = "WALLET_#{platform.upcase}_DOCS_ONLY"
  docs = gitlab.fetch("#{name}-docs")
  validate(publish["rules"] == [{"if" => main_release + %( && $#{docs_var} != "1")}] &&
           docs["rules"] == [{"if" => main_release + %( && $#{docs_var} == "1")}] &&
           docs["extends"] == "#{name}-publish" && docs["needs"] == ["#{name}-build"] &&
           docs["before_script"] == ["export #{docs_var}=1"], ".gitlab-ci.yml",
           "only a documentation repair on main may use the build alone")
  if platform == "swift"
    validate(build.fetch("script").include?(["mobile-ios", "script"]), ".gitlab-ci.yml",
             "the Swift build must run the iOS checks")
  end
  [*want[:checks], "#{name}-build", "#{name}-rebuild"].each do |check|
    job = gitlab.fetch(check)
    rule = job.fetch("rules").find { |r| r.is_a?(Hash) && r["if"].to_s.include?(%($SCHEDULE == "#{name}")) }
    validate(rule && rule.fetch("when", job.fetch("when", "on_success")) == "on_success" &&
             !rule.fetch("allow_failure", job["allow_failure"]),
             ".gitlab-ci.yml", "#{check} must run automatically and require success for #{name}")
    validate(job["environment"].nil? && !job.to_s.include?(want[:token]), ".gitlab-ci.yml",
             "#{check} must run without the publishing token")
  end
  signer = publish.dig("variables", "SIGNER_IDENTITY")
  validate(signer == "https://gitlab.com/idfoundry/oid4vcgo//.gitlab-ci.yml@refs/heads/main", ".gitlab-ci.yml",
           "the #{platform} release's signer must be this file's pipelines on main")
  script = publish.fetch("script").join("\n")
  sign = script.index("cosign sign-blob")
  check = script.index("cosign verify-blob")
  release = script.index("walletrelease publish")
  source = script.index('[ "$SOURCE_SHA" = "$CI_COMMIT_SHA" ]')
  validate(source && sign && check && release && source < sign && sign < check && check < release, ".gitlab-ci.yml",
           "check the source commit before signing and verify the #{want[:signed]}'s signature before publication")
  # SHA256SUMS lists the release's files, and is signed with them.
  signed = script[/for f in ([^;]+); do\n\s+(?:#[^\n]*\n\s+)*bundle_url=/, 1].to_s
  validate(signed.split.last == "SHA256SUMS", ".gitlab-ci.yml", "the #{platform} release must sign its SHA256SUMS")
  if platform == "kotlin"
    # The Maven package carries the signed files, so it's uploaded only
    # after they're checked, and before the release.
    maven = script.index("walletrelease maven")
    same = script.index('cmp "$B/maven/$f" "$B/assets/$f"')
    validate(maven && same && check < same && same < maven && maven < release, ".gitlab-ci.yml",
             "compare the Maven package with the signed files before uploading it, and upload it before the release")
    # Its POM and module metadata are signed and compared too, and
    # nothing else is uploaded with them.
    metadata = ['"oid4vcwallet-$V.pom"', '"oid4vcwallet-$V.module"']
    compared = script[/for f in ([^;]+); do\n\s+cmp "\$B\/maven\/\$f"/, 1].to_s
    only = script.index("unexpected files for the Maven registry")
    validate(metadata.all? { |f| signed.include?(f) && compared.include?(f) } && only && only < maven, ".gitlab-ci.yml",
             "sign the Maven package's POM and module metadata, compare them, and upload no other file")
    validate(recorded.match?(/sha256sum [^|\n]*"oid4vcwallet-\$V\.pom" "oid4vcwallet-\$V\.module" \| tee SHA256SUMS/), ".gitlab-ci.yml",
             "list the Maven package's POM and module metadata in SHA256SUMS")
  end
  want[:docs].each do |doc|
    commands = File.read(doc).gsub(/\\\s*\n\s*/, " ").scan(/cosign verify-blob [^\n`]+/)
    validate(!commands.empty?, doc, "missing consumer verification command")
    commands.each do |cmd|
      validate(cmd.include?("--certificate-identity #{signer}") && cmd.include?("--certificate-oidc-issuer https://gitlab.com"),
               doc, "consumer verification must pin the signer")
    end
  end
end
puts "Wallet release workflow policy passed"
