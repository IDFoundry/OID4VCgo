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

  docs = [file]
  if platform == "swift"
    # The Swift package's own documentation names its GitLab release's
    # check, below.
    docs += ["mobile/ios/package-swift-release.sh"]
  else
    docs += ["mobile/android/package-kotlin-release.sh", "mobile/android/docs/GettingStarted.md"]
  end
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
# The Swift package's GitLab release: the build job has no token, the
# publish job is the protected environment's, and each consumer check
# pins the signer the publish job verifies.
gitlab = YAML.safe_load_file(".gitlab-ci.yml", aliases: true, permitted_classes: [], permitted_symbols: [])
build, publish = gitlab.fetch_values("wallet-swift-release-build", "wallet-swift-release-publish")
validate(build["environment"].nil? && !build.to_s.include?("WALLET_SWIFT_TOKEN") && build["cache"] == [], ".gitlab-ci.yml",
         "wallet-swift-release-build must run without the token or a shared cache")
validate(publish.dig("environment", "name") == "mobile-release" && publish["needs"] == ["wallet-swift-release-build"],
         ".gitlab-ci.yml", "wallet-swift-release-publish must be the protected environment's and depend on the build")
signer = publish.dig("variables", "SIGNER_IDENTITY")
validate(signer == "https://gitlab.com/idfoundry/oid4vcgo//.gitlab-ci.yml@refs/heads/main", ".gitlab-ci.yml",
         "the Swift release's signer must be this file's pipelines on main")
script = publish.fetch("script").join("\n")
sign = script.index("cosign sign-blob")
check = script.index("cosign verify-blob")
release = script.index("walletrelease publish")
validate(sign && check && release && sign < check && check < release, ".gitlab-ci.yml",
         "verify the Swift framework's signature before publication")
["mobile/ios/package-swift-release.sh", *Dir.glob("mobile/ios/**/*.docc/GoingToProduction.md")].each do |doc|
  commands = File.read(doc).gsub(/\\\s*\n\s*/, " ").scan(/cosign verify-blob [^\n`]+/)
  validate(!commands.empty?, doc, "missing consumer verification command")
  commands.each do |cmd|
    validate(cmd.include?("--certificate-identity #{signer}") && cmd.include?("--certificate-oidc-issuer https://gitlab.com"),
             doc, "consumer verification must pin the signer")
  end
end
puts "Wallet release workflow policy passed"
