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

package infra.security.web.authentication.ott;

import java.io.IOException;

import infra.util.Assert;
import infra.security.authentication.ott.OneTimeToken;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.web.ServerHttpExchange;

/**
 * A {@link OneTimeTokenGenerationSuccessHandler} that performs a redirect to a specific
 * location
 *
 * @author Marcus da Coregio
 */
public final class RedirectOneTimeTokenGenerationSuccessHandler implements OneTimeTokenGenerationSuccessHandler {

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  private final String redirectUrl;

  /**
   * Constructs an instance of this class that redirects to the specified URL.
   */
  public RedirectOneTimeTokenGenerationSuccessHandler(String redirectUrl) {
    Assert.hasText(redirectUrl, "redirectUrl cannot be empty or null");
    this.redirectUrl = redirectUrl;
  }

  @Override
  public void handle(ServerHttpExchange request, OneTimeToken oneTimeToken) throws IOException {
    this.redirectStrategy.sendRedirect(request, this.redirectUrl);
  }

}
