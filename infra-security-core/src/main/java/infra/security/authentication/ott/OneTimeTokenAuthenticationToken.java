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

package infra.security.authentication.ott;

import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.util.Collections;

import infra.security.authentication.AbstractAuthenticationToken;

/**
 * Represents a One-Time Token authentication that can be authenticated or not.
 *
 * @author Marcus da Coregio
 */
public class OneTimeTokenAuthenticationToken extends AbstractAuthenticationToken {

  @Serial
  private static final long serialVersionUID = 1L;

  private final @Nullable Object principal;

  private final @Nullable String tokenValue;

  public OneTimeTokenAuthenticationToken(@Nullable String tokenValue) {
    super(Collections.emptyList());
    this.tokenValue = tokenValue;
    this.principal = null;
  }

  /**
   * Returns the one-time token value
   */
  public @Nullable String getTokenValue() {
    return this.tokenValue;
  }

  @Override
  public @Nullable Object getCredentials() {
    return this.tokenValue;
  }

  @Override
  public @Nullable Object getPrincipal() {
    return this.principal;
  }

}
