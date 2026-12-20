# Introducing Faster Issue Grouping

By The Sentry Team

At Sentry, we believe that developers deserve the best tools. In this blog post, we will explore our exciting new issue grouping engine — and we're thrilled to announce that it's available today!

## Background

As you might know, Sentry groups similar errors into issues. That being said, the old grouping was sometimes too eager — it merged errors that had nothing in common. Our new engine leverages machine learning embeddings to seamlessly group errors. It is robust, cutting-edge, and empowers teams to unlock faster debugging.

## Architecture

The new engine computes an embedding for each stack trace and compares it to existing issues. It's worth noting that this significantly reduced the number of wrongly merged issues in our tests — from 9.1% of issues to 2.4%. We also tried fuzzy matching on function names first, but it produced too many false merges on minified JavaScript, so we dropped it. The embeddings add about 4ms of latency per event at p99.

## Conclusion

At the end of the day, better grouping means less noise. Try Sentry for free today. We can't wait to see what you build!
