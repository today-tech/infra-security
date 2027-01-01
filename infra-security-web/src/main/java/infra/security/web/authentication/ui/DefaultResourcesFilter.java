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

package infra.security.web.authentication.ui;

import java.nio.charset.StandardCharsets;

import infra.core.io.ClassPathResource;
import infra.http.HttpMethod;
import infra.http.MediaType;
import infra.util.Assert;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * Serve common static assets used in default UIs, such as CSS or Javascript files. For
 * internal use only.
 *
 * @author Daniel Garnier-Moiroux
 */
public final class DefaultResourcesFilter extends GenericFilterBean {

  private final RequestMatcher matcher;

  private final ClassPathResource resource;

  private final MediaType mediaType;

  private DefaultResourcesFilter(RequestMatcher matcher, ClassPathResource resource, MediaType mediaType) {
    Assert.isTrue(resource.exists(), "classpath resource must exist");
    this.matcher = matcher;
    this.resource = resource;
    this.mediaType = mediaType;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (this.matcher.matches(request)) {
      request.setContentType(this.mediaType.toString());
      request.getWriter().write(this.resource.getContentAsString(StandardCharsets.UTF_8));
      return;
    }

    chain.doFilter(request);
  }

  @Override
  public String toString() {
    return "%s [matcher=%s, resource=%s]".formatted(getClass().getSimpleName(), this.matcher.toString(), this.resource.getPath());
  }

  /**
   * Create an instance of {@link DefaultResourcesFilter} serving INFRA Security's
   * default CSS stylesheet.
   * <p>
   * The created {@link DefaultResourcesFilter} matches requests
   * {@code HTTP GET /default-ui.css}, and returns the default stylesheet at
   * {@code infra/security/default-ui.css} with content-type
   * {@code text/css;charset=UTF-8}.
   *
   * @return -
   */
  public static DefaultResourcesFilter css() {
    return new DefaultResourcesFilter(pathPattern(HttpMethod.GET, "/default-ui.css").withinApplication(),
            new ClassPathResource("infra/security/default-ui.css"),
            new MediaType("text", "css", StandardCharsets.UTF_8));
  }

  /**
   * Create an instance of {@link DefaultResourcesFilter} serving INFRA Security's
   * default webauthn javascript.
   * <p>
   * The created {@link DefaultResourcesFilter} matches requests
   * {@code HTTP GET /login/webauthn.js}, and returns the default webauthn javascript at
   * {@code infra/security/infra-security-webauthn.js} with content-type
   * {@code text/javascript;charset=UTF-8}. This file is generated in the
   * {@code infra-security-javascript} project.
   *
   * @return -
   */
  public static DefaultResourcesFilter webauthn() {
    return new DefaultResourcesFilter(pathPattern(HttpMethod.GET, "/login/webauthn.js").withinApplication(),
            new ClassPathResource("infra/security/infra-security-webauthn.js"),
            new MediaType("text", "javascript", StandardCharsets.UTF_8));
  }

}
