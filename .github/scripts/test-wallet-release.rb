#!/usr/bin/env ruby
require "coverage"
report = ARGV.first
Coverage.start(lines: true) if report
require_relative "check-wallet-native-ci"
require_relative "check-wallet-release-workflows"

repo = "IDFoundry/OID4VCgo"
jobs = WalletNativeCI::JOBS.to_h { |name| [name, "success"] }
ios = "mobile-ios"

# Mock only the GitHub API boundary. The release tree is also the PR head
# tree. CI records the tree of the synthetic merge that the runners used.
def verify(repo, push: {}, pr: {}, head_tree: "tree", merged: true)
  checker = WalletNativeCI.new(repo) do |path|
    case path
    when %r{/workflows/ci.yml/runs\?event=(push|pull_request)&head_sha=(release|head)&}
      event, sha = Regexp.last_match.captures
      id = event == "push" ? 1 : 2
      [{"workflow_runs" => [{"id" => id, "event" => event, "head_sha" => sha,
                             "head_branch" => "main", "html_url" => "run/#{id}"}]}]
    when %r{/runs/([12])/jobs\?filter=latest&}
      data = Regexp.last_match[1] == "1" ? push : pr
      [{"jobs" => data.map { |name, result| {"name" => name, "conclusion" => result} }}]
    when %r{/commits/release/pulls\?}
      [[{"merged_at" => merged, "merge_commit_sha" => "release", "head" => {"sha" => "head"},
         "base" => {"ref" => "main", "repo" => {"full_name" => repo}}}]]
    when %r{/git/commits/head$}
      [{"tree" => {"sha" => head_tree}}]
    else
      raise ArgumentError, "Unexpected GitHub API call: #{path}"
    end
  end
  checker.passing_run("release", "tree")
end

equivalent = jobs.merge("wallet-release-tree/tree" => "success")
abort "Refused a passing push" unless verify(repo, push: jobs) == "run/1"
abort "Refused a merged, tree-equivalent PR" unless verify(repo, pr: equivalent) == "run/2"
abort "Accepted missing API 26 job" if verify(repo, push: jobs.reject { |name, _| name == "mobile-android-api26" })
%w[failure cancelled skipped].each do |result|
  abort "Accepted #{result} native job" if verify(repo, push: jobs.merge(ios => result))
end
abort "Accepted different tested tree" if verify(repo, pr: jobs.merge("wallet-release-tree/other" => "success"))
abort "Accepted different PR head contents" if verify(repo, pr: equivalent, head_tree: "other")
abort "Accepted unmerged PR" if verify(repo, pr: equivalent, merged: false)
abort "Accepted mixed results across runs" if verify(repo, push: jobs.reject { |n, _| n == ios },
                                                    pr: {ios => "success", "wallet-release-tree/tree" => "success"})
head, tree = `git rev-parse HEAD 'HEAD^{tree}'`.lines.map(&:chomp)
abort "Release checkout tree differs" unless WalletNativeCI.release_tree(head) == tree
gate = File.join(__dir__, "check-wallet-native-ci.rb")
error, status = Open3.capture2e({"GITHUB_SHA" => "0" * 40}, RbConfig.ruby, gate)
abort "Accepted a different checkout" unless !status.success? && error.include?("checkout differs")
puts "Wallet native CI gate tests passed"

# Sonar's generic coverage report accepts one record per executable source line.
if report
  results = Coverage.result
  File.open(report, "w") do |xml|
    xml.puts '<coverage version="1">'
    %w[check-wallet-native-ci.rb check-wallet-release-workflows.rb].each do |name|
      xml.puts %(<file path=".github/scripts/#{name}">)
      results.fetch(File.join(__dir__, name)).fetch(:lines).each_with_index do |hits, index|
        xml.puts %(<lineToCover lineNumber="#{index + 1}" covered="#{hits.positive?}"/>) if hits
      end
      xml.puts '</file>'
    end
    xml.puts '</coverage>'
  end
end
