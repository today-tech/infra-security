/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.util.matcher;

import org.jspecify.annotations.Nullable;

import java.util.Objects;

import infra.http.HttpMethod;
import infra.http.server.PathContainer;
import infra.security.web.access.intercept.RequestAuthorizationContext;
import infra.util.Assert;
import infra.web.ServerHttpExchange;
import infra.web.util.pattern.PathMatchInfo;
import infra.web.util.pattern.PathPattern;
import infra.web.util.pattern.PathPatternParser;

/**
 * A {@link RequestMatcher} that uses {@link PathPattern}s to match against each
 * {@link ServerHttpExchange}. By default the pattern matches the full request path,
 * just like annotated MVC controllers. Use {@link #withinApplication()} for endpoints
 * whose paths are relative to the application's context path.
 *
 * <p>
 * Use {@link PathPatternRequestMatcher.Builder#basePath} to share a path prefix
 * across multiple matchers.
 *
 * <p>
 * Note that the {@link infra.web.HandlerMapping} that contains the
 * related URI patterns must be using {@link PathPatternParser#defaultInstance}. If that
 * is not the case, use {@link PathPatternParser} to parse your path and provide a
 * {@link PathPattern} in the constructor.
 * </p>
 *
 * @author Josh Cummings
 * @author Andrey Litvitski
 */
public final class PathPatternRequestMatcher implements RequestMatcher {

  private final PathPattern pattern;

  private final RequestMatcher method;

  private final boolean withinApplication;

  private PathPatternRequestMatcher(PathPattern pattern, RequestMatcher method, boolean withinApplication) {
    this.pattern = pattern;
    this.method = method;
    this.withinApplication = withinApplication;
  }

  /**
   * Return a matcher for the same pattern and method, excluding the context path
   * declared by the exchange. Intended for endpoints served by filters.
   */
  public PathPatternRequestMatcher withinApplication() {
    return new PathPatternRequestMatcher(this.pattern, this.method, true);
  }

  /**
   * Construct a {@link PathPatternRequestMatcher} using the {@link PathPatternParser}
   * defaults.
   * <p>
   * If you are configuring a custom {@link PathPatternParser}, please use
   * {@link #withPathPatternParser} instead.
   *
   * @param pattern the URI pattern to match
   * @return a {@link PathPatternRequestMatcher} that matches requests to the given
   * {@code pattern}
   * @see PathPattern
   */
  public static PathPatternRequestMatcher pathPattern(String pattern) {
    return pathPattern(null, pattern);
  }

  /**
   * Construct a {@link PathPatternRequestMatcher} using the {@link PathPatternParser}
   * defaults.
   * <p>
   * If you are configuring a custom {@link PathPatternParser}, please use
   * {@link #withPathPatternParser} instead.
   *
   * @param method the HTTP method to match, {@code null} indicates that the method does
   * not matter
   * @param pattern the URI pattern to match
   * @return a {@link PathPatternRequestMatcher} that matches requests to the given
   * {@code pattern} and {@code method}
   * @see PathPattern
   */
  public static PathPatternRequestMatcher pathPattern(@Nullable HttpMethod method, String pattern) {
    return withDefaults().matcher(method, pattern);
  }

  /**
   * Use {@link PathPatternParser#defaultInstance} to parse path patterns.
   *
   * @return a {@link Builder} that matches the full request path
   */
  public static Builder withDefaults() {
    return new Builder();
  }

  /**
   * Use this {@link PathPatternParser} to parse path patterns.
   *
   * @param parser the {@link PathPatternParser} to use
   * @return a {@link Builder} that uses the supplied parser
   */
  public static Builder withPathPatternParser(PathPatternParser parser) {
    Assert.notNull(parser, "pathPatternParser is required");
    return new Builder(parser);
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public boolean matches(ServerHttpExchange request) {
    return matcher(request).isMatch();
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public MatchResult matcher(ServerHttpExchange request) {
    if (!this.method.matches(request)) {
      return MatchResult.notMatch();
    }
    PathContainer path = this.withinApplication ? request.getRequestPath().pathWithinApplication() : request.getRequestPath();
    PathMatchInfo info = this.pattern.matchAndExtract(path);
    return (info != null) ? MatchResult.match(info.getUriVariables()) : MatchResult.notMatch();
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public boolean equals(@Nullable Object o) {
    if (!(o instanceof PathPatternRequestMatcher that)) {
      return false;
    }
    return this.withinApplication == that.withinApplication
            && Objects.equals(this.pattern, that.pattern)
            && Objects.equals(this.method, that.method);
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public int hashCode() {
    return Objects.hash(this.pattern, this.method, this.withinApplication);
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public String toString() {
    StringBuilder request = new StringBuilder();
    if (this.method instanceof HttpMethodRequestMatcher m) {
      request.append(m.method.name()).append(' ');
    }
    return "PathPattern [" + request + this.pattern + "]";
  }

  /**
   * A builder for specifying various elements of a request for the purpose of creating
   * a {@link PathPatternRequestMatcher}.
   *
   * <p>
   * To match resources under {@code /api/my/resource}, use
   * {@code PathPatternRequestMatcher.pathPattern("/api/my/resource/**")}.
   *
   * <p>
   * If you have many paths that have a common path prefix, you can use
   * {@link #basePath} to reduce repetition like so:
   *
   * <pre>
   *     PathPatternRequestMatcher.Builder mvc = withDefaults().basePath("/mvc");
   *     http
   *         .authorizeHttpRequests((authorize) -> authorize
   *              .requestMatchers(mvc.matcher("/user/**")).hasAuthority("user")
   *              .requestMatchers(mvc.matcher("/admin/**")).hasAuthority("admin")
   *         )
   *             ...
   * </pre>
   */
  public static final class Builder {

    private final PathPatternParser parser;

    private final String basePath;

    Builder() {
      this(PathPatternParser.defaultInstance);
    }

    Builder(PathPatternParser parser) {
      this(parser, "");
    }

    Builder(PathPatternParser parser, String basePath) {
      this.parser = parser;
      this.basePath = basePath;
    }

    /**
     * Match requests starting with this {@code basePath}.
     *
     * <p>
     * Prefixes should be of the form {@code /my/prefix}, starting with a slash, not
     * ending in a slash, and not containing and wildcards The special value
     * {@code "/"} may be used to indicate the root context.
     *
     * @param basePath the path prefix
     * @return the {@link Builder} for more configuration
     */
    public Builder basePath(String basePath) {
      Assert.notNull(basePath, "basePath is required");
      Assert.isTrue(basePath.startsWith("/"), "basePath must start with '/'");
      Assert.isTrue("/".equals(basePath) || !basePath.endsWith("/"), "basePath must not end with a slash");
      Assert.isTrue(!basePath.contains("*"), "basePath must not contain a star");
      return new Builder(this.parser, basePath);
    }

    /**
     * Match requests having this path pattern.
     *
     * <p>
     * When the HTTP {@code method} is null, then the matcher does not consider the
     * HTTP method
     *
     * <p>
     * Path patterns always start with a slash and may contain placeholders. They can
     * also be followed by {@code /**} to signify all URIs under a given path.
     *
     * <p>
     * Patterns apply to the full request path by default. A
     * {@link #basePath} may be specified to reuse a common prefix such as {@code /api}.
     *
     * <p>
     * The following are valid patterns and their meaning
     * <ul>
     * <li>{@code /path} - match exactly and only `/path`</li>
     * <li>{@code /path/**} - match `/path` and any of its descendants</li>
     * <li>{@code /path/{value}/**} - match `/path/subdirectory` and any of its
     * descendants, capturing the value of the subdirectory in
     * {@link RequestAuthorizationContext#getVariables()}</li>
     * </ul>
     *
     * <p>
     * A more comprehensive list can be found at {@link PathPattern}.
     *
     * @param path the path pattern to match
     * @return the {@link Builder} for more configuration
     */
    public PathPatternRequestMatcher matcher(String path) {
      return matcher(null, path);
    }

    /**
     * Match requests having this {@link HttpMethod} and path pattern.
     *
     * <p>
     * When the HTTP {@code method} is null, then the matcher does not consider the
     * HTTP method
     *
     * <p>
     * Path patterns always start with a slash and may contain placeholders. They can
     * also be followed by {@code /**} to signify all URIs under a given path.
     *
     * <p>
     * Patterns apply to the full request path by default. A
     * {@link #basePath} may be specified to reuse a common prefix such as {@code /api}.
     *
     * <p>
     * The following are valid patterns and their meaning
     * <ul>
     * <li>{@code /path} - match exactly and only `/path`</li>
     * <li>{@code /path/**} - match `/path` and any of its descendants</li>
     * <li>{@code /path/{value}/**} - match `/path/subdirectory` and any of its
     * descendants, capturing the value of the subdirectory in
     * {@link RequestAuthorizationContext#getVariables()}</li>
     * </ul>
     *
     * <p>
     * A more comprehensive list can be found at {@link PathPattern}.
     *
     * @param method the {@link HttpMethod} to match, may be null
     * @param path the path pattern to match
     * @return the {@link Builder} for more configuration
     */
    public PathPatternRequestMatcher matcher(@Nullable HttpMethod method, String path) {
      Assert.notNull(path, "pattern is required");
      Assert.isTrue(path.startsWith("/"), "pattern must start with a /");
      String prefix = ("/".equals(this.basePath)) ? "" : this.basePath;
      PathPattern pathPattern = this.parser.parse(prefix + path);
      return new PathPatternRequestMatcher(pathPattern,
              method != null ? new HttpMethodRequestMatcher(method) : AnyRequestMatcher.INSTANCE, false);
    }

  }

  private static final class HttpMethodRequestMatcher implements RequestMatcher {

    private final HttpMethod method;

    HttpMethodRequestMatcher(HttpMethod method) {
      this.method = method;
    }

    @Override
    public boolean matches(ServerHttpExchange request) {
      return this.method.equals(request.getMethod());
    }

    @Override
    public boolean equals(Object o) {
      if (!(o instanceof HttpMethodRequestMatcher that)) {
        return false;
      }
      return Objects.equals(this.method, that.method);
    }

    @Override
    public int hashCode() {
      return Objects.hash(this.method);
    }

    @Override
    public String toString() {
      return "HttpMethod [" + this.method + "]";
    }

  }

}
