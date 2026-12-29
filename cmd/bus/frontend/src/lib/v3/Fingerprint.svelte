<script lang="ts">
  let { text }: { text: string } = $props();
</script>

<p lang="en" dir="ltr" translate="no">{text}</p>

<style>
  p {
    white-space: pre-wrap;
    overflow-wrap: normal;
    word-break: normal;
    hyphens: none;
    line-height: 1.6;
    user-select: text;
  }
</style>
