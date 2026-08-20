#!/usr/bin/env node
/**
 * Build Script for MkDocs Site
 * Validates markdown, generates navigation, builds search index
 */

import { readFile, writeFile, readdir, stat, mkdir } from 'fs/promises';
import { join, relative, extname, basename } from 'path';
import { fileURLToPath } from 'url';
import matter from 'gray-matter';
import { marked } from 'marked';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const DOCS_DIR = join(__dirname, '..', 'docs');
const SITE_DIR = join(__dirname, '..', 'site');
const MKDOCS_CONFIG = join(__dirname, '..', 'mkdocs.yml');

interface NavItem {
  title: string;
  path?: string;
  children?: NavItem[];
}

interface PageMeta {
  title: string;
  description?: string;
  difficulty?: 'beginner' | 'intermediate' | 'advanced';
  tags?: string[];
  related?: string[];
  last_updated?: string;
}

async function getAllMarkdownFiles(dir: string): Promise<string[]> {
  const files: string[] = [];
  const entries = await readdir(dir, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...await getAllMarkdownFiles(fullPath));
    } else if (extname(entry.name) === '.md') {
      files.push(fullPath);
    }
  }

  return files;
}

async function parseMarkdown(filePath: string): Promise<{ meta: PageMeta; content: string }> {
  const content = await readFile(filePath, 'utf-8');
  const { data, content: markdownContent } = matter(content);
  return {
    meta: data as PageMeta,
    content: markdownContent
  };
}

async function generateNav(files: string[]): Promise<NavItem[]> {
  const nav: NavItem[] = [];
  const sectionMap = new Map<string, NavItem>();

  // Sort files for consistent ordering
  files.sort();

  for (const file of files) {
    const relPath = relative(DOCS_DIR, file);
    const parts = relPath.split('/');
    const fileName = basename(file, '.md');

    // Skip special files
    if (fileName === 'START-HERE' || fileName === 'QUICK-REFERENCE') continue;

    const meta = await parseMarkdown(file).then(r => r.meta);
    const title = meta.title || fileName.replace(/-/g, ' ').replace(/\b\w/g, c => c.toUpperCase());

    if (parts.length === 1) {
      // Top-level doc
      nav.push({ title, path: relPath.replace('.md', '.html') });
    } else {
      // Nested under section
      const section = parts[0];
      if (!sectionMap.has(section)) {
        const sectionTitle = section.replace(/^\d+-/, '').replace(/-/g, ' ');
        sectionMap.set(section, { title: sectionTitle, children: [] });
      }
      sectionMap.get(section)!.children!.push({
        title,
        path: relPath.replace('.md', '.html')
      });
    }
  }

  // Add sections with children
  for (const [, section] of sectionMap) {
    if (section.children && section.children.length > 0) {
      nav.push(section);
    }
  }

  return nav;
}

async function generateSearchIndex(files: string[]): Promise<Array<{
  title: string;
  path: string;
  content: string;
  category: string;
  difficulty: string;
  tags: string[];
}>> {
  const index = [];

  for (const file of files) {
    const relPath = relative(DOCS_DIR, file);
    const { meta, content } = await parseMarkdown(file);

    // Extract first few paragraphs as summary
    const textContent = content
      .replace(/```[\s\S]*?```/g, '') // Remove code blocks
      .replace(/`[^`]+`/g, '') // Remove inline code
      .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1') // Links to text
      .replace(/#{1,6}\s/g, '') // Headers
      .replace(/\n+/g, ' ')
      .slice(0, 500);

    const category = relPath.split('/')[0].replace(/^\d+-/, '');

    index.push({
      title: meta.title || basename(file, '.md'),
      path: relPath.replace('.md', '.html'),
      content: textContent,
      category,
      difficulty: meta.difficulty || 'beginner',
      tags: meta.tags || []
    });
  }

  return index;
}

async function validateLinks(files: string[]): Promise<string[]> {
  const errors: string[] = [];
  const allPaths = new Set(files.map(f => relative(DOCS_DIR, f).replace(/\.md$/, '.html')));

  for (const file of files) {
    const content = await readFile(file, 'utf-8');

    // Find markdown links
    const linkRegex = /\[([^\]]+)\]\(([^)]+)\)/g;
    let match;
    while ((match = linkRegex.exec(content)) !== null) {
      const link = match[2];

      // Skip external links
      if (link.startsWith('http://') || link.startsWith('https://') || link.startsWith('mailto:')) {
        continue;
      }

      // Skip anchors
      if (link.startsWith('#')) {
        continue;
      }

      // Resolve relative link
      const fileDir = join(DOCS_DIR, relative(DOCS_DIR, file).split('/').slice(0, -1).join('/'));
      const rawResolved = join(fileDir, link);
      const isDir = await stat(rawResolved).then(s => s.isDirectory()).catch(() => false);

      const resolved = rawResolved.replace(/\.md$/, '.html');
      const relResolved = relative(DOCS_DIR, resolved);

      const isValidFile = allPaths.has(relResolved) || allPaths.has(relResolved.replace(/\.html$/, '/index.html'));
      const isChildDir = Array.from(allPaths).some(p => p.startsWith(relResolved.replace(/\/$/, '') + '/'));

      if (!isValidFile && !isDir && !isChildDir) {
        errors.push(`${file}: Broken link "${link}" -> "${relResolved}"`);
      }
    }
  }

  return errors;
}

async function buildMkDocsConfig(nav: NavItem[]): Promise<void> {
  const config = `
site_name: appsec-encyclopedia
site_description: The definitive application security reference — vulnerabilities, AI security workflows, and secure coding patterns
site_author: Realnirmalkc
site_url: https://learn.appsec-encyclopedia.pages.dev
repo_url: https://github.com/Realnirmalkc/appsec-encyclopedia
repo_name: Realnirmalkc/appsec-encyclopedia
edit_uri: edit/main/docs/

theme:
  name: material
  palette:
    - scheme: default
      primary: indigo
      accent: indigo
      toggle:
        icon: material/brightness-7
        name: Switch to dark mode
    - scheme: slate
      primary: indigo
      accent: indigo
      toggle:
        icon: material/brightness-4
        name: Switch to light mode
  font:
    text: Roboto
    code: Roboto Mono
  features:
    - navigation.tabs
    - navigation.sections
    - navigation.expand
    - navigation.top
    - search.highlight
    - search.share
    - content.code.copy
    - content.code.annotate
    - content.tabs.link

markdown_extensions:
  - pymdownx.highlight:
      anchor_linenums: true
      line_spans: __span
      pygments_lang_class: true
  - pymdownx.inlinehilite
  - pymdownx.snippets
  - pymdownx.superfences:
      custom_fences:
        - name: mermaid
          class: mermaid
          format: !!python/name:pymdownx.superfences.fence_code_format
  - pymdownx.tabbed:
      alternate_style: true
  - pymdownx.tasklist:
      custom_checkbox: true
  - pymdownx.details
  - pymdownx.emoji:
      emoji_index: !!python/name:material.extensions.emoji.twemoji
      emoji_generator: !!python/name:material.extensions.emoji.to_svg
  - admonition
  - pymdownx.details
  - attr_list
  - md_in_html
  - toc:
      permalink: true
      slugify: !!python/name:pymdownx.slugs.slugify

plugins:
  - search:
      lang: en
      separator: '[\\s\\-\\.]+'
  - git-revision-date-localized:
      enable_creation_date: true
      type: date
  - minify:
      minify_html: true

extra:
  social:
    - icon: fontawesome/brands/github
      link: https://github.com/Realnirmalkc
    - icon: fontawesome/brands/twitter
      link: https://twitter.com/Realnirmalkc
  analytics:
    provider: google
    property: G-XXXXXXXXXX
  consent:
    title: Cookie consent
    description: >-
      We use cookies to recognize your repeated visits and preferences, as well
      as to measure the effectiveness of our documentation and whether users
      find what they're searching for. With your consent, you're helping us to
      make our documentation better.
  generator: false

nav:
${nav.map(item => formatNavItem(item, 2)).join('\n')}

copyright: >
  &copy; 2024 Realnirmalkc. Built with <a href="https://www.mkdocs.org/">MkDocs</a>
  using the <a href="https://squidfunk.github.io/mkdocs-material/">Material</a> theme.
  Content licensed under MIT.
`;

  await writeFile(MKDOCS_CONFIG, config.trim());
  console.log('Generated mkdocs.yml');
}

function formatNavItem(item: NavItem, indent: number): string {
  const spaces = ' '.repeat(indent);
  if (item.path && !item.children) {
    return `${spaces}- ${item.title}: ${item.path}`;
  }
  if (item.children) {
    const children = item.children.map(c => formatNavItem(c, indent + 2)).join('\n');
    return `${spaces}- ${item.title}:\n${children}`;
  }
  return `${spaces}- ${item.title}`;
}

async function main() {
  console.log('Building site...');

  const files = await getAllMarkdownFiles(DOCS_DIR);
  console.log(`Found ${files.length} markdown files`);

  // Validate links
  const linkErrors = await validateLinks(files);
  if (linkErrors.length > 0) {
    console.error('Link validation failed:');
    for (const error of linkErrors) {
      console.error(`  ${error}`);
    }
    process.exit(1);
  }
  console.log('Link validation passed');

  // Generate navigation
  const nav = await generateNav(files);
  await buildMkDocsConfig(nav);

  // Generate search index
  const searchIndex = await generateSearchIndex(files);
  await mkdir(SITE_DIR, { recursive: true });
  await writeFile(join(SITE_DIR, 'search-index.json'), JSON.stringify(searchIndex, null, 2));
  console.log(`Generated search index with ${searchIndex.length} entries`);

  // Copy static assets
  // (mkdocs handles this during build)

  console.log('Build preparation complete. Run `mkdocs build` to generate site.');
}

main().catch(console.error);