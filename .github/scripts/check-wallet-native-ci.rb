#!/usr/bin/env ruby
# Run before packaging a wallet. A push tests its head; a pull request
# tests a synthetic merge. For a merged PR, require CI's tested-tree job.
require "json"
require "open3"

class WalletNativeCI
  JOBS = %w[mobile-ios mobile-android mobile-android-api26].freeze

  def initialize(repo, &get_pages)
    @repo = repo
    @get_pages = get_pages
  end

  def self.release_tree(sha)
    output, status = Open3.capture2("git", "rev-parse", "HEAD", "HEAD^{tree}")
    head, tree = output.lines.map(&:chomp)
    abort "The checkout differs from the dispatched commit" unless status.success? && head == sha && tree
    tree
  end

  def passing_run(sha, tree)
    push = find_run(sha, "push", JOBS)
    return push if push

    pulls = entries("commits/#{sha}/pulls?per_page=100")
    pulls.each do |pr|
      next unless pr["merged_at"] && pr["merge_commit_sha"] == sha
      next unless pr.dig("base", "ref") == "main" && pr.dig("base", "repo", "full_name") == @repo

      head = pr.fetch("head").fetch("sha")
      # Only trust PR workflow definitions and scripts that reached this release.
      actual_tree = @get_pages.call("repos/#{@repo}/git/commits/#{head}").first.fetch("tree").fetch("sha")
      next unless actual_tree == tree

      run = find_run(head, "pull_request", JOBS + ["wallet-release-tree/#{tree}"])
      return run if run
    end
    nil
  end

  private

  def entries(path, key = nil)
    @get_pages.call("repos/#{@repo}/#{path}").flat_map { |page| key ? page.fetch(key) : page }
  end

  def find_run(sha, event, required)
    path = "actions/workflows/ci.yml/runs?event=#{event}&head_sha=#{sha}&status=completed&per_page=100"
    entries(path, "workflow_runs").each do |run|
      next unless run["event"] == event && run["head_sha"] == sha
      next if event == "push" && run["head_branch"] != "main"

      jobs = entries("actions/runs/#{run.fetch('id')}/jobs?filter=latest&per_page=100", "jobs")
      results = jobs.group_by { |job| job.fetch("name") }
      passing = required.all? do |name|
        results.fetch(name, []).map { |job| job["conclusion"] } == ["success"]
      end
      return run.fetch("html_url") if passing
    end
    nil
  end
end

if $PROGRAM_NAME == __FILE__
  sha = ENV.fetch("GITHUB_SHA")
  tree = WalletNativeCI.release_tree(sha)

  checker = WalletNativeCI.new(ENV.fetch("GITHUB_REPOSITORY")) do |path|
    output, status = Open3.capture2("gh", "api", "--paginate", "--slurp", path)
    abort "Cannot read native CI evidence from #{path}" unless status.success?
    JSON.parse(output)
  end
  run = checker.passing_run(sha, tree)
  abort "No passing iOS, Android and API 26 CI results for release tree #{tree}" unless run
  puts "Native wallet CI passed for #{tree}: #{run}"
end
