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

package infra.security.web.authentication.session;

import infra.session.Session;
import infra.web.ServerHttpExchange;

/**
 * Uses {@code ServerHttpExchange.changeSessionId()} to protect against session fixation
 * attacks. This is the default implementation.
 *
 * @author Rob Winch
 */
public final class ChangeSessionIdAuthenticationStrategy extends AbstractSessionFixationProtectionStrategy {

  @Override
  Session applySessionFixation(ServerHttpExchange request) {
    request.changeSessionId();
    return request.getSession();
  }

}
