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

package infra.security.web.authentication.ott;

import infra.http.HttpMethod;
import infra.util.Assert;
import infra.security.authentication.ott.GenerateOneTimeTokenRequest;
import infra.security.authentication.ott.OneTimeToken;
import infra.security.authentication.ott.OneTimeTokenService;
import infra.security.web.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Filter that process a One-Time Token generation request.
 *
 * @author Marcus da Coregio
 * @see OneTimeTokenService
 */
public final class GenerateOneTimeTokenFilter extends GenericFilterBean {

  public static final String DEFAULT_GENERATE_URL = "/ott/generate";

  private final OneTimeTokenService tokenService;

  private final OneTimeTokenGenerationSuccessHandler tokenGenerationSuccessHandler;

  private RequestMatcher requestMatcher = PathPatternRequestMatcher.withDefaults()
          .matcher(HttpMethod.POST, DEFAULT_GENERATE_URL).withinApplication();

  private GenerateOneTimeTokenRequestResolver requestResolver = new DefaultGenerateOneTimeTokenRequestResolver();

  public GenerateOneTimeTokenFilter(OneTimeTokenService tokenService,
          OneTimeTokenGenerationSuccessHandler tokenGenerationSuccessHandler) {
    Assert.notNull(tokenService, "tokenService is required");
    Assert.notNull(tokenGenerationSuccessHandler, "tokenGenerationSuccessHandler is required");
    this.tokenService = tokenService;
    this.tokenGenerationSuccessHandler = tokenGenerationSuccessHandler;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.requestMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }
    GenerateOneTimeTokenRequest generateRequest = this.requestResolver.resolve(request);
    if (generateRequest == null) {
      chain.doFilter(request);
      return;
    }
    OneTimeToken ott = this.tokenService.generate(generateRequest);
    this.tokenGenerationSuccessHandler.handle(request, ott);
  }

  /**
   * Use the given {@link RequestMatcher} to match the request.
   */
  public void setRequestMatcher(RequestMatcher requestMatcher) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    this.requestMatcher = requestMatcher;
  }

  /**
   * Use the given {@link GenerateOneTimeTokenRequestResolver} to resolve
   * {@link GenerateOneTimeTokenRequest}.
   *
   * @param requestResolver {@link GenerateOneTimeTokenRequestResolver}
   */
  public void setRequestResolver(GenerateOneTimeTokenRequestResolver requestResolver) {
    Assert.notNull(requestResolver, "requestResolver is required");
    this.requestResolver = requestResolver;
  }

}
