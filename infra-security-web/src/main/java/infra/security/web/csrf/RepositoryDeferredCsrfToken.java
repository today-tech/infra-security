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

package infra.security.web.csrf;

import org.jspecify.annotations.Nullable;

import java.util.Objects;

import infra.web.ServerHttpExchange;

/**
 * @author Rob Winch
 * @author Steve Riesenberg
 */
final class RepositoryDeferredCsrfToken implements DeferredCsrfToken {

  private final CsrfTokenRepository csrfTokenRepository;

  private final ServerHttpExchange request;

  private @Nullable CsrfToken csrfToken;

  private boolean missingToken;

  RepositoryDeferredCsrfToken(CsrfTokenRepository csrfTokenRepository, ServerHttpExchange request) {
    this.csrfTokenRepository = csrfTokenRepository;
    this.request = request;
  }

  @Override
  public CsrfToken get() {
    init();
    return Objects.requireNonNull(this.csrfToken);
  }

  @Override
  public boolean isGenerated() {
    init();
    return this.missingToken;
  }

  private void init() {
    if (this.csrfToken != null) {
      return;
    }

    this.csrfToken = this.csrfTokenRepository.loadToken(this.request);
    this.missingToken = (this.csrfToken == null);
    if (this.missingToken) {
      this.csrfToken = this.csrfTokenRepository.generateToken(this.request);
      this.csrfTokenRepository.saveToken(this.csrfToken, this.request);
    }
  }

}
