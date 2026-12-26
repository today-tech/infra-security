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

package infra.security.util;

import org.jspecify.annotations.Nullable;

import infra.core.io.ByteArrayResource;

/**
 * An in memory implementation of Infra {@link infra.core.io.Resource}
 * interface.
 * <p>
 * Used to create a bean factory from an XML string, rather than a file.
 * </p>
 *
 * @author Luke Taylor
 */
public class InMemoryResource extends ByteArrayResource {

  public InMemoryResource(String source) {
    super(source.getBytes());
  }

  public InMemoryResource(byte[] source, @Nullable String description) {
    super(source, description);
  }

}
