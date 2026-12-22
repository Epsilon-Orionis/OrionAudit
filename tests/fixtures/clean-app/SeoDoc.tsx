export function SeoDoc({ schema }: { schema: Record<string, unknown> }) {
  return (
    <section>
      <p>Configure your /api/webhook endpoint in the dashboard.</p>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(schema).replace(/</g, "\\u003c") }}
      />
    </section>
  );
}
