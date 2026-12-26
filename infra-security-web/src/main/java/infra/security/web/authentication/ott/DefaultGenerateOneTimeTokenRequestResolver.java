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

import org.jspecify.annotations.Nullable;

import java.time.Duration;

import infra.util.Assert;
import infra.security.authentication.ott.GenerateOneTimeTokenRequest;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Default implementation of {@link GenerateOneTimeTokenRequestResolver}. Resolves
 * {@link GenerateOneTimeTokenRequest} from username parameter.
 *
 * @author Max Batischev
 */
public final class DefaultGenerateOneTimeTokenRequestResolver implements GenerateOneTimeTokenRequestResolver {

  private static final Duration DEFAULT_EXPIRES_IN = Duration.ofMinutes(5);

  private Duration expiresIn = DEFAULT_EXPIRES_IN;

  @Override
  public @Nullable GenerateOneTimeTokenRequest resolve(ServerHttpExchange request) {
    String username = request.getParameter("username");
    if (!StringUtils.hasText(username)) {
      return null;
    }
    return new GenerateOneTimeTokenRequest(username, this.expiresIn);
  }

  /**
   * Sets one-time token expiration time
   *
   * @param expiresIn one-time token expiration time
   */
  public void setExpiresIn(Duration expiresIn) {
    Assert.notNull(expiresIn, "expiresIn is required");
    this.expiresIn = expiresIn;
  }

}
