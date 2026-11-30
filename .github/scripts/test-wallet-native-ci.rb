#!/usr/bin/env ruby
require_relative "check-wallet-native-ci"

repo = "IDFoundry/OID4VCgo"
jobs = WalletNativeCI::JOBS.to_h { |name| [name, "success"] }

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
      raise "Unexpected GitHub API call: #{path}"
    end
  end
  checker.passing_run("release", "tree")
end

equivalent = jobs.merge("wallet-release-tree/tree" => "success")
raise "passing push" unless verify(repo, push: jobs) == "run/1"
raise "merged, tree-equivalent PR" unless verify(repo, pr: equivalent) == "run/2"
raise "missing API 26 job" if verify(repo, push: jobs.reject { |name, _| name == "mobile-android-api26" })
%w[failure cancelled skipped].each do |result|
  raise "accepted #{result} native job" if verify(repo, push: jobs.merge("mobile-ios" => result))
end
raise "different tested tree" if verify(repo, pr: jobs.merge("wallet-release-tree/other" => "success"))
raise "different PR head contents" if verify(repo, pr: equivalent, head_tree: "other")
raise "unmerged PR" if verify(repo, pr: equivalent, merged: false)
raise "mixed results across runs" if verify(repo, push: jobs.reject { |n, _| n == "mobile-ios" },
                                           pr: {"mobile-ios" => "success", "wallet-release-tree/tree" => "success"})
puts "Wallet native CI gate tests passed"
