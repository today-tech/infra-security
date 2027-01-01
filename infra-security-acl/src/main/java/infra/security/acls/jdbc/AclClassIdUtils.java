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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.acls.jdbc;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import org.jspecify.annotations.Nullable;
import infra.core.conversion.ConversionFailedException;
import infra.core.conversion.ConversionService;
import infra.core.TypeDescriptor;
import infra.core.conversion.Converter;
import infra.core.conversion.support.GenericConversionService;
import infra.util.Assert;

import java.io.Serializable;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

import infra.security.acls.model.ObjectIdentity;

/**
 * Utility class for helping convert database representations of
 * {@link ObjectIdentity#getIdentifier()} into the correct Java type as specified by
 * <code>acl_class.class_id_type</code>.
 *
 * @author paulwheeler
 */
class AclClassIdUtils {

  private static final String DEFAULT_CLASS_ID_TYPE_COLUMN_NAME = "class_id_type";

  private static final Logger log = LoggerFactory.getLogger(AclClassIdUtils.class);

  private ConversionService conversionService;

  AclClassIdUtils() {
    GenericConversionService genericConversionService = new GenericConversionService();
    genericConversionService.addConverter(String.class, Long.class, new StringToLongConverter());
    genericConversionService.addConverter(String.class, UUID.class, new StringToUUIDConverter());
    this.conversionService = genericConversionService;
  }

  AclClassIdUtils(ConversionService conversionService) {
    Assert.notNull(conversionService, "conversionService is required");
    this.conversionService = conversionService;
  }

  /**
   * Converts the raw type from the database into the right Java type. For most
   * applications the 'raw type' will be Long, for some applications it could be String.
   *
   * @param identifier The identifier from the database
   * @param resultSet Result set of the query
   * @return The identifier in the appropriate target Java type. Typically Long or UUID.
   * @throws SQLException if reading the identifier type fails
   */
  @Nullable Serializable identifierFrom(Serializable identifier, ResultSet resultSet) throws SQLException {
    Class<? extends Serializable> classIdType = classIdTypeFrom(resultSet);
    if (isString(identifier) && classIdType != null && canConvertFromStringTo(classIdType)) {
      return convertFromStringTo((String) identifier, classIdType);
    }
    // Assume it should be a Long type
    return convertToLong(identifier);
  }

  private boolean hasValidClassIdType(ResultSet resultSet) {
    try {
      return classIdTypeFrom(resultSet) != null;
    }
    catch (SQLException ex) {
      log.debug("Unable to obtain the class id type", ex);
      return false;
    }
  }

  private @Nullable Class<? extends Serializable> classIdTypeFrom(ResultSet resultSet) throws SQLException {
    try {
      return classIdTypeFrom(resultSet.getString(DEFAULT_CLASS_ID_TYPE_COLUMN_NAME));
    }
    catch (SQLException ex) {
      log.debug("Unable to obtain the class id type", ex);
      return null;
    }
  }

  private @Nullable Class<? extends Serializable> classIdTypeFrom(String className) {
    if (className == null) {
      return null;
    }
    try {
      return Class.forName(className).asSubclass(Serializable.class);
    }
    catch (ClassNotFoundException ex) {
      log.debug("Unable to find class id type on classpath", ex);
      return null;
    }
    catch (ClassCastException ex) {
      log.debug("Class id type is not a Serializable type", ex);
      return null;
    }
  }

  private <T> boolean canConvertFromStringTo(Class<T> targetType) {
    return this.conversionService.canConvert(String.class, targetType);
  }

  private <T extends Serializable> @Nullable T convertFromStringTo(String identifier, Class<T> targetType) {
    return this.conversionService.convert(identifier, targetType);
  }

  /**
   * Converts to a {@link Long}, attempting to use the {@link ConversionService} if
   * available.
   *
   * @param identifier The identifier
   * @return Long version of the identifier
   * @throws NumberFormatException if the string cannot be parsed to a long.
   * @throws infra.core.conversion.ConversionException if a conversion
   * exception occurred
   * @throws IllegalArgumentException if targetType is null
   */
  private @Nullable Long convertToLong(Serializable identifier) {
    if (this.conversionService.canConvert(identifier.getClass(), Long.class)) {
      return this.conversionService.convert(identifier, Long.class);
    }
    return Long.valueOf(identifier.toString());
  }

  private boolean isString(Serializable object) {
    return object.getClass().isAssignableFrom(String.class);
  }

  void setConversionService(ConversionService conversionService) {
    Assert.notNull(conversionService, "conversionService is required");
    this.conversionService = conversionService;
  }

  private static final class StringToLongConverter implements Converter<String, Long> {

    @Override
    public Long convert(@Nullable String identifierAsString) {
      if (identifierAsString == null) {
        throw new ConversionFailedException(TypeDescriptor.valueOf(String.class),
                TypeDescriptor.valueOf(Long.class), identifierAsString, new NullPointerException());

      }
      return Long.parseLong(identifierAsString);
    }

  }

  private static final class StringToUUIDConverter implements Converter<String, UUID> {

    @Override
    public UUID convert(@Nullable String identifierAsString) {
      if (identifierAsString == null) {
        throw new ConversionFailedException(TypeDescriptor.valueOf(String.class),
                TypeDescriptor.valueOf(UUID.class), identifierAsString, new NullPointerException());

      }
      return UUID.fromString(identifierAsString);
    }

  }

}
