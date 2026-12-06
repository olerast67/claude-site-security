import { marked } from "marked";
import { listPosts } from "../lib/db";

export default async function Page() {
  const posts = listPosts();
  return <main>{posts.map((p) => <article key={p.id}>{marked.parse(p.body)}</article>)}</main>;
}
