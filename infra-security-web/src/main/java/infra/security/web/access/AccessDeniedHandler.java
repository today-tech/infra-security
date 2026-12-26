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

package infra.security.web.access;

import java.io.IOException;

import infra.security.access.AccessDeniedException;
import infra.web.ServerHttpExchange;

/**
 * Used by {@link ExceptionTranslationFilter} to handle an
 * <code>AccessDeniedException</code>.
 *
 * @author Ben Alex
 */
public interface AccessDeniedHandler {

  /**
   * Handles an access denied failure.
   *
   * @param request that resulted in an <code>AccessDeniedException</code>
   * @param accessDeniedException that caused the invocation
   * @throws IOException in the event of an IOException
   */
  void handle(ServerHttpExchange request, AccessDeniedException accessDeniedException)
          throws Exception;

}
