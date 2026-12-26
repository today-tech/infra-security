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

package infra.security.web.authentication;

import org.jspecify.annotations.Nullable;

import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.web.ServerHttpExchange;

/**
 * A strategy used for converting from a {@link ServerHttpExchange} to an
 * {@link Authentication} of particular type. Used to authenticate with appropriate
 * {@link AuthenticationManager}. If the result is null, then it signals that no
 * authentication attempt should be made. It is also possible to throw
 * {@link AuthenticationException} within the {@link #convert(ServerHttpExchange)} if
 * there was invalid Authentication scheme value.
 *
 * @author Sergey Bespalov
 */
public interface AuthenticationConverter {

  @Nullable
  Authentication convert(ServerHttpExchange request);

}
