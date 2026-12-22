export function Bio({ html }: { html: string }) {
  if (typeof document !== 'undefined') {
    document.body.innerHTML = html;
  }
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
