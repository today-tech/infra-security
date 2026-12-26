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

package infra.security.authorization.method;

import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;

/**
 * An {@link AuthorizationEventPublisher} implementation that does nothing.
 *
 * @author Max Batischev
 */
final class NoOpAuthorizationEventPublisher implements AuthorizationEventPublisher {

  @Override
  public <T> void publishAuthorizationEvent(Supplier<Authentication> authentication, T object,
          @Nullable AuthorizationResult result) {

  }

}
