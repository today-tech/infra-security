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

package infra.security.web.util;

import infra.web.DelegatingServerHttpExchange;
import infra.web.ServerHttpExchange;

/**
 * Base class for response wrappers which encapsulate the logic for handling an event when
 * the {@link ServerHttpExchange} is committed.
 *
 * @author Rob Winch
 */
public abstract class OnCommittedResponseWrapper extends DelegatingServerHttpExchange {

  /**
   * @param delegate the response to be wrapped
   */
  public OnCommittedResponseWrapper(ServerHttpExchange delegate) {
    super(delegate);
    registerCommittingCallback(this::onResponseCommitting);
  }

  /**
   * Implement the logic for handling the
   * {@link ServerHttpExchange} being committed
   */
  protected abstract void onResponseCommitting();

}
