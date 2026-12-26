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

import java.io.IOException;

import infra.security.core.AuthenticationException;
import infra.security.web.AuthenticationEntryPoint;
import infra.web.ServerHttpExchange;

/**
 * An {@link AuthenticationEntryPoint} implementation that does nothing.
 *
 * @author Marcus da Coregio
 */
public class NoOpAuthenticationEntryPoint implements AuthenticationEntryPoint {

  @Override
  public void commence(ServerHttpExchange context, AuthenticationException authException) throws IOException {

  }

}
