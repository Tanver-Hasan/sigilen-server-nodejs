# Maintaining the SDK wiki

Edit `wiki/Home.md`, the guides and `wiki/_Sidebar.md` together. Link sibling pages as `[Quickstart](Quickstart.md)` so the source is readable in GitHub as well as in the Wiki. Use flat Markdown files with letters, digits, underscores or hyphens in the name. Run `node --test .github/wiki.test.mjs` from the repository root.

Pull requests check the guides without write permissions. After a merge to the default branch, **Actions > SDK wiki** converts sibling links to Wiki URLs and pushes changed pages using the repository's built-in token. No separate publication secret is needed.

For first use, enable Wikis in repository settings and save the initial **Home** page in the Wiki tab. If initialization happens after the merge, run **SDK wiki** manually from the default branch. The workflow needs `contents: write` for the publication job.

The repository owns every page with a matching filename. Edit those pages here, not in the Wiki editor. The sync never deletes other pages. If a guide is retired or renamed, review incoming links and archive the old wiki page separately.
