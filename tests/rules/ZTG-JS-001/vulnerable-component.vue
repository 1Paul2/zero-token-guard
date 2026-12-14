<template>
  <p>{{ result }}</p>
</template>

<script setup lang="ts">
const props = defineProps<{ formula: string }>();
const result = eval(props.formula);
</script>
